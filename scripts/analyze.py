#!/usr/bin/env python3
"""
analyze.py - Turn raw audit data into severity-rated findings.

Consumes inventory.json (discover.py) + ports.json (scan_ports.py) and, optionally,
per-device findings (e.g. audit_mikrotik.py). Applies audit logic and emits a single
consolidated findings.json. This is the "results" step: the tools collect data, this
turns it into what's actually wrong.

Optionally pass --wan-view to indicate the port results were gathered from OUTSIDE
(i.e. what the internet can see) — exposed management/camera ports then become
CRITICAL instead of informational.

Usage:
  python3 analyze.py --inventory inventory.json --ports ports.json --json findings.json
  python3 analyze.py --ports wan_ports.json --wan-view --merge mt.json --json findings.json
"""
import argparse, json, sys

PLAINTEXT_MGMT = {23: "Telnet", 80: "HTTP-admin", 21: "FTP", 161: "SNMP"}
MGMT_PORTS = {22: "SSH", 23: "Telnet", 80: "HTTP", 443: "HTTPS", 3389: "RDP",
              5900: "VNC", 8291: "Winbox", 8728: "MikroTik-API", 8080: "HTTP-alt",
              8443: "HTTPS-alt", 10000: "Webmin"}
CAMERA_PORTS = {554: "RTSP", 8000: "NVR", 37777: "Dahua", 34567: "DVR"}
KNOWN_ROLES_HINT = {  # vendor -> likely role, to auto-tag inventory
    "MikroTik": "router/switch", "Ubiquiti": "AP/router", "TP-Link": "switch/AP",
    "Hikvision": "CCTV", "Dahua": "CCTV", "Raspberry Pi": "server/appliance",
}


def add(f, sev, title, device, detail, fix):
    f.append({"severity": sev, "title": title, "device": device,
              "detail": detail, "remediation": fix})


def analyze(inventory, ports, wan_view=False):
    findings = []
    inv_by_ip = {h["ip"]: h for h in inventory.get("hosts", [])}

    # Auto-tag roles from vendor for the inventory appendix
    for h in inv_by_ip.values():
        if not h.get("role"):
            h["role"] = KNOWN_ROLES_HINT.get(h.get("vendor", ""), "")

    # Unknown devices (up, but no vendor/hostname) — worth confirming
    for h in inventory.get("hosts", []):
        if not h.get("vendor") and not h.get("hostname"):
            add(findings, "INFO", "Unidentified device on the network", h["ip"],
                f"MAC {h.get('mac') or 'unknown'} — no vendor/hostname match.",
                "Identify the device; if unrecognized, isolate or block it.")

    results = ports.get("results", {})
    for ip, entries in results.items():
        vendor = inv_by_ip.get(ip, {}).get("vendor", "")
        open_ports = {e["port"]: e for e in entries}

        for port, e in open_ports.items():
            svc = e.get("service", "")
            prod = e.get("product", "")

            # Plaintext management protocols
            if port in PLAINTEXT_MGMT:
                sev = "CRITICAL" if wan_view else "HIGH"
                add(findings, sev,
                    f"Plaintext management protocol exposed ({PLAINTEXT_MGMT[port]})",
                    ip, f"Port {port} ({svc}) {'reachable from WAN' if wan_view else 'open'}."
                        + (f" Banner: {prod}" if prod else ""),
                    f"Disable {PLAINTEXT_MGMT[port]}; use SSH/HTTPS. Restrict to mgmt subnet.")

            # Any management plane visible from the internet = critical
            elif wan_view and port in MGMT_PORTS:
                add(findings, "CRITICAL",
                    f"Management interface exposed to the Internet ({MGMT_PORTS[port]})",
                    ip, f"Port {port} reachable from WAN.",
                    "Remove WAN exposure. Manage over VPN; restrict by source IP.")

            # Camera/NVR/RTSP visible from internet = critical
            elif wan_view and port in CAMERA_PORTS:
                add(findings, "CRITICAL",
                    f"Camera/NVR service exposed to the Internet ({CAMERA_PORTS[port]})",
                    ip, f"Port {port} ({svc}) reachable from WAN.",
                    "Remove port-forward. Provide remote viewing via VPN only.")

        # LAN-side hygiene checks (non-WAN)
        if not wan_view:
            if 23 not in open_ports and 80 in open_ports and 443 not in open_ports:
                add(findings, "MEDIUM", "HTTP admin without HTTPS", ip,
                    "Only plain HTTP management present.",
                    "Enable HTTPS and disable plain HTTP admin.")
            # CCTV device offering RTSP broadly on the LAN
            if vendor in ("Hikvision", "Dahua") and 554 in open_ports:
                add(findings, "MEDIUM", "Camera RTSP reachable on the LAN", ip,
                    "RTSP open to the whole LAN, not just the NVR/VMS.",
                    "Restrict RTSP/ONVIF to the NVR; place cameras on an isolated VLAN.")
            # SNMP v1/v2c
            if 161 in open_ports:
                add(findings, "MEDIUM", "SNMP service present", ip,
                    "Verify it is not v1/v2c with a default community (e.g. 'public').",
                    "Use SNMPv3 (auth+priv) or disable SNMP.")

    return findings, inv_by_ip


def main():
    ap = argparse.ArgumentParser(description="Analyze audit data into findings")
    ap.add_argument("--inventory", help="inventory.json from discover.py")
    ap.add_argument("--ports", required=True, help="ports.json from scan_ports.py")
    ap.add_argument("--wan-view", action="store_true",
                    help="Port data was collected from outside (internet-facing view)")
    ap.add_argument("--merge", nargs="*", default=[],
                    help="Extra findings JSON files to merge (e.g. audit_mikrotik.py output)")
    ap.add_argument("--json", help="Write consolidated findings JSON here")
    args = ap.parse_args()

    inventory = {"hosts": []}
    if args.inventory:
        with open(args.inventory) as f:
            inventory = json.load(f)
    with open(args.ports) as f:
        ports = json.load(f)

    findings, inv_by_ip = analyze(inventory, ports, args.wan_view)

    for path in args.merge:
        try:
            with open(path) as f:
                extra = json.load(f)
            for x in extra.get("findings", []):
                x.setdefault("device", extra.get("device", ""))
                x.setdefault("detail", "")
                findings.append(x)
        except Exception as e:
            print(f"[!] Could not merge {path}: {e}", file=sys.stderr)

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    findings.sort(key=lambda x: order.get(x.get("severity", "INFO"), 9))

    counts = {}
    for x in findings:
        counts[x["severity"]] = counts.get(x["severity"], 0) + 1

    print("\n===== FINDINGS SUMMARY =====")
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        if counts.get(sev):
            print(f"  {sev:<9}: {counts[sev]}")
    print("============================\n")
    for x in findings:
        print(f"[{x['severity']}] {x['title']} — {x.get('device','')}")
        if x.get("detail"):
            print(f"    {x['detail']}")
        print(f"    FIX: {x['remediation']}\n")

    if args.json:
        out = {"summary": counts, "findings": findings,
               "inventory": list(inv_by_ip.values())}
        with open(args.json, "w") as f:
            json.dump(out, f, indent=2)
        print(f"[+] Consolidated findings written to {args.json}", file=sys.stderr)


if __name__ == "__main__":
    main()
