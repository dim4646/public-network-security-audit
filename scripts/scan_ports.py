#!/usr/bin/env python3
"""
scan_ports.py - Port & service enumeration for an AUTHORIZED network audit.

Read-only. For each in-scope host, finds open ports and identifies the service.
Prefers nmap -sV (accurate service/version detection, gentle timing). Falls back
to a pure-Python concurrent connect scan of a curated port list + banner grab.

Focus is on ports that matter for a security review: management planes
(SSH/Telnet/HTTP/HTTPS/Winbox/RDP/VNC), file/dir services, and camera/NVR ports.

Usage:
  python3 scan_ports.py --targets 192.168.1.1,192.168.1.50
  python3 scan_ports.py --inventory inventory.json --json ports.json
  python3 scan_ports.py --targets 192.168.1.1 --full   # scan all 1-65535 (nmap only)
"""
import argparse, json, shutil, socket, subprocess, sys, re
from concurrent.futures import ThreadPoolExecutor

# Curated ports that matter in a security audit, with a label.
AUDIT_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 135: "msrpc", 139: "netbios", 143: "imap",
    161: "snmp", 443: "https", 445: "smb", 554: "rtsp", 587: "smtp",
    993: "imaps", 995: "pop3s", 1900: "upnp", 2000: "cisco/ubnt",
    3306: "mysql", 3389: "rdp", 5000: "http-alt", 5060: "sip",
    5900: "vnc", 6379: "redis", 7547: "cwmp/tr069", 8000: "http-nvr",
    8080: "http-proxy", 8081: "http-alt", 8082: "http-alt",
    8291: "winbox", 8443: "https-alt", 8728: "mikrotik-api",
    8729: "mikrotik-api-ssl", 8888: "http-alt", 9000: "http-alt",
    37777: "dahua", 34567: "dvr", 49152: "upnp-http",
}
# Plaintext / risky management protocols to flag downstream.
PLAINTEXT_MGMT = {23: "telnet", 80: "http", 21: "ftp", 161: "snmp"}


def have_nmap():
    return shutil.which("nmap") is not None


def nmap_scan(targets, full=False):
    """Return {ip: [ {port, proto, service, product, version, state} ]}."""
    port_arg = "-p-" if full else "-p" + ",".join(str(p) for p in AUDIT_PORTS)
    cmd = ["nmap", "-sV", "--version-light", "-Pn", "-n",
           "-T3", "--max-retries", "1", port_arg, "-oG", "-"] + targets
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=1800).stdout
    except Exception as e:
        print(f"[!] nmap failed ({e}); falling back to python scan", file=sys.stderr)
        return None
    results = {}
    for line in out.splitlines():
        m = re.match(r"Host: (\d+\.\d+\.\d+\.\d+).*?Ports: (.+)", line)
        if not m:
            continue
        ip, ports = m.group(1), m.group(2)
        entries = []
        for chunk in ports.split(","):
            f = chunk.strip().split("/")
            if len(f) >= 5 and f[1] == "open":
                entries.append({
                    "port": int(f[0]), "proto": f[2],
                    "service": f[4] or AUDIT_PORTS.get(int(f[0]), "?"),
                    "product": (f[6] if len(f) > 6 else "").strip(),
                    "state": "open",
                })
        if entries:
            results[ip] = entries
    return results


def grab_banner(ip, port, timeout=1.0):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        if s.connect_ex((ip, port)) != 0:
            s.close(); return None
        banner = ""
        try:
            if port in (80, 8080, 8000, 8443, 443):
                s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
            banner = s.recv(120).decode("latin-1", "ignore").strip().split("\n")[0]
        except Exception:
            pass
        s.close()
        return banner
    except Exception:
        return None


def py_scan_host(ip, ports, timeout=0.6):
    open_ports = []
    for port in ports:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            if s.connect_ex((ip, port)) == 0:
                s.close()
                open_ports.append({
                    "port": port, "proto": "tcp",
                    "service": AUDIT_PORTS.get(port, "?"),
                    "product": grab_banner(ip, port) or "",
                    "state": "open",
                })
            else:
                s.close()
        except Exception:
            pass
    return open_ports


def py_scan(targets, workers=50):
    ports = list(AUDIT_PORTS)
    results = {}
    with ThreadPoolExecutor(max_workers=workers) as ex:
        for ip, res in zip(targets, ex.map(lambda t: py_scan_host(t, ports), targets)):
            if res:
                results[ip] = res
    return results


def main():
    ap = argparse.ArgumentParser(description="Authorized port & service enumeration")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--targets", help="Comma-separated IPs")
    g.add_argument("--inventory", help="inventory.json from discover.py")
    ap.add_argument("--full", action="store_true", help="Full 1-65535 (nmap only)")
    ap.add_argument("--json", help="Write results JSON to this path")
    args = ap.parse_args()

    if args.inventory:
        with open(args.inventory) as f:
            targets = [h["ip"] for h in json.load(f)["hosts"]]
    else:
        targets = [t.strip() for t in args.targets.split(",") if t.strip()]

    print(f"[*] Scanning {len(targets)} authorized target(s)...", file=sys.stderr)
    results = nmap_scan(targets, args.full) if have_nmap() else None
    method = "nmap -sV"
    if results is None:
        method = "python connect-scan"
        results = py_scan(targets)

    print(f"[*] Method: {method}\n", file=sys.stderr)
    for ip in targets:
        entries = results.get(ip, [])
        print(f"== {ip} ==")
        if not entries:
            print("   (no audited ports open)")
        for e in entries:
            flag = "  <-- PLAINTEXT MGMT" if e["port"] in PLAINTEXT_MGMT else ""
            prod = f" [{e['product']}]" if e.get("product") else ""
            print(f"   {e['port']:>5}/{e['proto']}  {e['service']}{prod}{flag}")
        print()

    if args.json:
        with open(args.json, "w") as f:
            json.dump({"method": method, "results": results}, f, indent=2)
        print(f"[+] Port results written to {args.json}", file=sys.stderr)


if __name__ == "__main__":
    main()
