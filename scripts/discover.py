#!/usr/bin/env python3
"""
discover.py - Host discovery & inventory for an AUTHORIZED network audit.

Read-only. Finds live hosts on an in-scope subnet and identifies them by
IP / MAC / vendor. Prefers nmap if installed (accurate, gentle), otherwise
falls back to a pure-Python concurrent TCP-connect sweep + ARP cache read.

Usage:
  python3 discover.py 192.168.1.0/24
  python3 discover.py 192.168.1.0/24 --json inventory.json
  python3 discover.py 192.168.1.0/24 --ports 22,80,443,8291  # liveness ports for fallback

Output: prints a table and (with --json) writes structured inventory JSON that
scan_ports.py and analyze.py consume.
"""
import argparse, ipaddress, json, shutil, socket, subprocess, sys, re
from concurrent.futures import ThreadPoolExecutor

# Minimal offline OUI->vendor map for gear common on these sites.
# Extend freely; this just avoids needing an internet OUI lookup.
OUI = {
    "18:FD:74": "MikroTik", "48:8F:5A": "MikroTik", "2C:C8:1B": "MikroTik",
    "64:D1:54": "MikroTik", "CC:2D:E0": "MikroTik", "DC:2C:6E": "MikroTik",
    "FC:EC:DA": "Ubiquiti", "24:5A:4C": "Ubiquiti", "78:8A:20": "Ubiquiti",
    "68:D7:9A": "Ubiquiti", "F0:9F:C2": "Ubiquiti", "B4:FB:E4": "Ubiquiti",
    "50:C7:BF": "TP-Link", "A4:2B:B0": "TP-Link", "AC:84:C6": "TP-Link",
    "C0:06:C3": "TP-Link", "98:DA:C4": "TP-Link",
    "C0:56:E3": "Hikvision", "44:19:B6": "Hikvision", "BC:AD:28": "Hikvision",
    "4C:BD:8F": "Dahua", "3C:EF:8C": "Dahua", "90:02:A9": "Dahua",
    "B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi", "E4:5F:01": "Raspberry Pi",
    "00:50:56": "VMware", "00:0C:29": "VMware",
}

# Ports used only for liveness detection in the no-nmap fallback.
DEFAULT_LIVENESS_PORTS = [22, 23, 53, 80, 135, 139, 443, 445, 554, 8000, 8291, 8080, 8443, 9000]


def vendor_for(mac):
    if not mac:
        return ""
    p = mac.upper().replace("-", ":")[:8]
    return OUI.get(p, "")


def read_arp_cache():
    """Return {ip: mac} from the OS ARP cache. Best source of MAC addresses."""
    table = {}
    # Linux /proc
    try:
        with open("/proc/net/arp") as f:
            next(f)
            for line in f:
                cols = line.split()
                if len(cols) >= 4 and cols[3] != "00:00:00:00:00:00":
                    table[cols[0]] = cols[3].upper()
        if table:
            return table
    except FileNotFoundError:
        pass
    # Fallback: parse `arp -a` / `ip neigh`
    for cmd in (["ip", "neigh"], ["arp", "-a"]):
        if shutil.which(cmd[0]):
            try:
                out = subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout
                for ip, mac in re.findall(r"(\d+\.\d+\.\d+\.\d+).*?([0-9a-fA-F:]{17})", out):
                    table[ip] = mac.upper()
                if table:
                    return table
            except Exception:
                pass
    return table


def nmap_ping_sweep(cidr):
    """Use nmap -sn (no port scan, gentle) for host discovery. Returns [ip...]."""
    try:
        out = subprocess.run(
            ["nmap", "-sn", "-n", "--max-retries", "1", cidr],
            capture_output=True, text=True, timeout=300).stdout
        return re.findall(r"Nmap scan report for (\d+\.\d+\.\d+\.\d+)", out)
    except Exception:
        return None


def tcp_alive(ip, ports, timeout=0.4):
    """Fallback liveness: host is 'up' if any liveness port answers."""
    for port in ports:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            if s.connect_ex((ip, port)) == 0:
                s.close()
                return True
            s.close()
        except Exception:
            pass
    return False


def discover(cidr, liveness_ports, workers=100):
    net = ipaddress.ip_network(cidr, strict=False)
    live = nmap_ping_sweep(cidr)
    method = "nmap -sn"
    if live is None:  # nmap not present -> TCP fallback
        method = "tcp-connect fallback"
        hosts = [str(h) for h in net.hosts()]
        live = []
        with ThreadPoolExecutor(max_workers=workers) as ex:
            for ip, up in zip(hosts, ex.map(lambda h: tcp_alive(h, liveness_ports), hosts)):
                if up:
                    live.append(ip)
    return sorted(set(live), key=lambda x: tuple(int(o) for o in x.split("."))), method


def main():
    ap = argparse.ArgumentParser(description="Authorized network host discovery & inventory")
    ap.add_argument("cidr", help="In-scope subnet, e.g. 192.168.1.0/24")
    ap.add_argument("--ports", default=",".join(map(str, DEFAULT_LIVENESS_PORTS)),
                    help="Liveness ports for the no-nmap fallback")
    ap.add_argument("--json", help="Write inventory JSON to this path")
    args = ap.parse_args()

    liveness = [int(p) for p in args.ports.split(",") if p.strip()]
    print(f"[*] Discovering hosts on {args.cidr} (authorized scope only)...", file=sys.stderr)
    hosts, method = discover(args.cidr, liveness)
    arp = read_arp_cache()

    inventory = []
    for ip in hosts:
        mac = arp.get(ip, "")
        try:
            hostname = socket.gethostbyaddr(ip)[0]
        except Exception:
            hostname = ""
        inventory.append({
            "ip": ip, "mac": mac, "vendor": vendor_for(mac),
            "hostname": hostname, "role": "", "notes": "",
        })

    print(f"[*] Method: {method} | {len(inventory)} host(s) found\n", file=sys.stderr)
    print(f"{'IP':<16}{'MAC':<19}{'VENDOR':<14}{'HOSTNAME'}")
    print("-" * 70)
    for h in inventory:
        print(f"{h['ip']:<16}{h['mac'] or '-':<19}{h['vendor'] or '-':<14}{h['hostname'] or '-'}")

    if args.json:
        with open(args.json, "w") as f:
            json.dump({"scope": args.cidr, "method": method, "hosts": inventory}, f, indent=2)
        print(f"\n[+] Inventory written to {args.json}", file=sys.stderr)


if __name__ == "__main__":
    main()
