#!/usr/bin/env python3
"""
audit_mikrotik.py - Read-only RouterOS config audit over SSH.

For an AUTHORIZED audit where you have admin (or read-only) credentials on the
MikroTik. Logs in over SSH, runs ONLY read/print commands, and checks the config
against the hardening baseline. Writes findings JSON that analyze.py / the report
step consume. It never changes anything on the router.

Requires: paramiko  (pip install paramiko)

Usage:
  python3 audit_mikrotik.py 192.168.1.1 -u admin
  python3 audit_mikrotik.py 192.168.1.1 -u audit --key ~/.ssh/id_rsa --json mt.json
"""
import argparse, getpass, json, sys

try:
    import paramiko
except ImportError:
    sys.exit("[!] paramiko not installed. Run: pip install paramiko")

# Read-only commands. Nothing here modifies the router.
COMMANDS = {
    "version":  "/system resource print",
    "routerboard": "/system routerboard print",
    "services": "/ip service print detail",
    "users":    "/user print detail",
    "fw_filter": "/ip firewall filter print",
    "fw_nat":   "/ip firewall nat print",
    "upnp":     "/ip upnp print",
    "mac_server": "/tool mac-server print",
    "mac_winbox": "/tool mac-server mac-winbox print",
    "discovery": "/ip neighbor discovery-settings print",
    "cloud":    "/ip cloud print",
    "ntp":      "/system ntp client print",
    "socks":    "/ip socks print",
    "bandwidth": "/tool bandwidth-server print",
    "romon":    "/tool romon print",
}


def run(client, cmd, timeout=15):
    stdin, stdout, stderr = client.exec_command(cmd, timeout=timeout)
    return stdout.read().decode("utf-8", "ignore")


def add(findings, sev, title, detail, fix):
    findings.append({"severity": sev, "title": title, "detail": detail,
                     "remediation": fix, "device": "MikroTik"})


def analyze(raw):
    """Turn raw command output into findings against the hardening baseline."""
    f = []
    low = {k: v.lower() for k, v in raw.items()}

    # Insecure / plaintext management services enabled
    svc = low.get("services", "")
    for name, sev, fix in [
        ("telnet", "HIGH", "Disable Telnet; use SSH."),
        ("ftp", "MEDIUM", "Disable FTP if unused."),
        ("www ", "MEDIUM", "Use www-ssl (HTTPS) instead of plain HTTP admin."),
        ("api ", "MEDIUM", "Disable plain API; use api-ssl if needed."),
    ]:
        for line in svc.splitlines():
            if name in line and " x " not in line and "disabled" not in line:
                # not marked disabled (X flag)
                if not line.strip().startswith("") or " x" not in line:
                    add(f, sev, f"Management service '{name.strip()}' appears enabled",
                        line.strip(), fix)
                break

    # Winbox / services reachable without address restriction
    if "winbox" in svc:
        for line in svc.splitlines():
            if "winbox" in line and "0.0.0.0/0" in line:
                add(f, "HIGH", "Winbox not restricted by source address",
                    line.strip(),
                    "Set /ip service winbox address= to trusted LAN/mgmt subnets only.")
                break
    # Any service with available-from 0.0.0.0/0 is worth flagging
    for line in svc.splitlines():
        if "0.0.0.0/0" in line and ("winbox" in line or "ssh" in line or "www" in line or "api" in line):
            add(f, "MEDIUM", "Management service open to any source (0.0.0.0/0)",
                line.strip(),
                "Restrict 'available from' to management subnets on all /ip service entries.")
            break

    # UPnP enabled
    if "upnp" in low and "enabled: yes" in low["upnp"]:
        add(f, "MEDIUM", "UPnP enabled on router",
            "UPnP can auto-open inbound ports.",
            "Disable UPnP: /ip upnp set enabled=no (unless explicitly required).")

    # MAC-server / MAC-Winbox exposed on all interfaces
    if "all" in low.get("mac_server", "") and "allowed-interface-list=all" in low.get("mac_server", ""):
        add(f, "MEDIUM", "MAC-Telnet server allowed on all interfaces",
            raw.get("mac_server", "").strip()[:200],
            "Restrict MAC-server to LAN only (allowed-interface-list=LAN); disable on WAN.")

    # Bandwidth-test server enabled
    if "enabled: yes" in low.get("bandwidth", ""):
        add(f, "LOW", "Bandwidth-test server enabled",
            "Can be abused for resource exhaustion.",
            "Disable: /tool bandwidth-server set enabled=no.")

    # SOCKS proxy enabled
    if "enabled: yes" in low.get("socks", ""):
        add(f, "HIGH", "SOCKS proxy enabled",
            "Open SOCKS can be abused as an open proxy.",
            "Disable: /ip socks set enabled=no unless explicitly required and ACL'd.")

    # NTP not set -> unreliable log timestamps
    if "ntp" in low and ("enabled: no" in low["ntp"] or "servers:" not in low["ntp"] and "server-dns" not in low["ntp"]):
        add(f, "LOW", "NTP client not configured",
            "Log/footage timestamps may be wrong.",
            "Configure /system ntp client with reliable servers.")

    # Firewall: look for an input default-drop
    fw = low.get("fw_filter", "")
    if "chain=input" in fw and "action=drop" not in fw:
        add(f, "HIGH", "No default-drop on firewall input chain",
            "The router's own services may be reachable without an explicit deny.",
            "Add a final 'chain=input action=drop' after allowing established/related + mgmt.")
    if not fw.strip():
        add(f, "HIGH", "Firewall filter appears empty",
            "No filter rules found.",
            "Implement default-deny inbound with established/related allowed.")

    # RouterOS version (informational; flag old 6.x line for review)
    ver = raw.get("version", "")
    for line in ver.splitlines():
        if "version:" in line.lower():
            add(f, "INFO", "RouterOS version (verify against latest stable)",
                line.strip(),
                "Compare running version to current stable; upgrade if behind. Update RouterBOOT too.")
            break

    # Cloud / DDNS exposure (informational)
    if "ddns-enabled: yes" in low.get("cloud", ""):
        add(f, "INFO", "IP Cloud DDNS enabled",
            "Router is publishing a public hostname.",
            "Confirm this is intended; it makes the router easier to locate.")

    return f


def main():
    ap = argparse.ArgumentParser(description="Read-only RouterOS hardening audit over SSH")
    ap.add_argument("host", help="Router IP")
    ap.add_argument("-u", "--user", required=True)
    ap.add_argument("-p", "--port", type=int, default=22)
    ap.add_argument("--key", help="Path to private key (else prompts for password)")
    ap.add_argument("--json", help="Write findings JSON here")
    ap.add_argument("--raw", help="Also dump raw command output here")
    args = ap.parse_args()

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    kwargs = {"hostname": args.host, "port": args.port, "username": args.user, "timeout": 15}
    if args.key:
        kwargs["key_filename"] = args.key
    else:
        kwargs["password"] = getpass.getpass(f"Password for {args.user}@{args.host}: ")

    print(f"[*] Connecting to {args.host} (read-only audit)...", file=sys.stderr)
    client.connect(**kwargs)
    raw = {}
    for name, cmd in COMMANDS.items():
        try:
            raw[name] = run(client, cmd)
        except Exception as e:
            raw[name] = f"[error: {e}]"
    client.close()

    findings = analyze(raw)
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    findings.sort(key=lambda x: order.get(x["severity"], 9))

    print(f"\n[*] MikroTik audit: {len(findings)} finding(s)\n")
    for x in findings:
        print(f"[{x['severity']}] {x['title']}")
        print(f"    -> {x['remediation']}")
    if args.raw:
        with open(args.raw, "w") as fp:
            json.dump(raw, fp, indent=2)
    if args.json:
        with open(args.json, "w") as fp:
            json.dump({"device": args.host, "findings": findings}, fp, indent=2)
        print(f"\n[+] Findings written to {args.json}", file=sys.stderr)


if __name__ == "__main__":
    main()
