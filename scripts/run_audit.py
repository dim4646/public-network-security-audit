#!/usr/bin/env python3
"""
run_audit.py - Orchestrate a full AUTHORIZED network audit end to end.

Pipeline:  discover -> scan_ports -> (optional MikroTik config audit) -> analyze
Produces:  inventory.json, ports.json, [mt.json], findings.json  in an output dir.

Authorization gate: refuses to run without --authorized-by and --scope, and prints
an authorization banner into the output. A security audit requires permission; this
makes that explicit and recorded.

Usage:
  python3 run_audit.py 192.168.1.0/24 \
      --authorized-by "Owner, work order #123" --scope "Main office LAN" \
      --out ./audit_2026-07-12

  # include a read-only MikroTik config audit:
  python3 run_audit.py 192.168.1.0/24 \
      --authorized-by "Owner" --scope "Main LAN" \
      --mikrotik 192.168.1.1 --mt-user admin --out ./audit
"""
import argparse, json, os, subprocess, sys, datetime

HERE = os.path.dirname(os.path.abspath(__file__))


def run(step, cmd):
    print(f"\n=== {step} ===", file=sys.stderr)
    print("    $ " + " ".join(cmd), file=sys.stderr)
    r = subprocess.run(cmd)
    if r.returncode != 0:
        print(f"[!] {step} returned {r.returncode}", file=sys.stderr)
    return r.returncode


def main():
    ap = argparse.ArgumentParser(description="Run a full authorized network audit")
    ap.add_argument("cidr", help="In-scope subnet, e.g. 192.168.1.0/24")
    ap.add_argument("--authorized-by", required=True,
                    help="Who authorized this audit (name / work order / contract)")
    ap.add_argument("--scope", required=True, help="Human description of the scope")
    ap.add_argument("--out", default="./audit_out", help="Output directory")
    ap.add_argument("--mikrotik", help="MikroTik IP for read-only config audit")
    ap.add_argument("--mt-user", help="MikroTik SSH username")
    ap.add_argument("--mt-key", help="MikroTik SSH private key path")
    ap.add_argument("--full", action="store_true", help="Full port range (nmap only)")
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    inv = os.path.join(args.out, "inventory.json")
    ports = os.path.join(args.out, "ports.json")
    findings = os.path.join(args.out, "findings.json")
    mt = os.path.join(args.out, "mikrotik.json")

    # Authorization record
    auth = {
        "authorized_by": args.authorized_by,
        "scope": args.scope,
        "target": args.cidr,
        "started": datetime.datetime.now().isoformat(timespec="seconds"),
    }
    with open(os.path.join(args.out, "authorization.json"), "w") as f:
        json.dump(auth, f, indent=2)
    print("=" * 60)
    print("AUTHORIZED NETWORK AUDIT")
    print(f"  Target       : {args.cidr}")
    print(f"  Scope        : {args.scope}")
    print(f"  Authorized by: {args.authorized_by}")
    print(f"  Started      : {auth['started']}")
    print("=" * 60)

    py = sys.executable
    run("Discovery", [py, os.path.join(HERE, "discover.py"), args.cidr, "--json", inv])
    scan_cmd = [py, os.path.join(HERE, "scan_ports.py"), "--inventory", inv, "--json", ports]
    if args.full:
        scan_cmd.append("--full")
    run("Port & service scan", scan_cmd)

    merge = []
    if args.mikrotik and args.mt_user:
        mt_cmd = [py, os.path.join(HERE, "audit_mikrotik.py"), args.mikrotik,
                  "-u", args.mt_user, "--json", mt]
        if args.mt_key:
            mt_cmd += ["--key", args.mt_key]
        if run("MikroTik config audit", mt_cmd) == 0:
            merge = ["--merge", mt]

    analyze_cmd = [py, os.path.join(HERE, "analyze.py"),
                   "--inventory", inv, "--ports", ports, "--json", findings] + merge
    run("Analysis", analyze_cmd)

    print(f"\n[+] Audit complete. Artifacts in: {args.out}")
    print("    - authorization.json  (scope & permission record)")
    print("    - inventory.json      (devices found)")
    print("    - ports.json          (open ports/services)")
    if merge:
        print("    - mikrotik.json       (router config findings)")
    print("    - findings.json       (consolidated, severity-rated results)")
    print("\nNext: feed findings.json into the report template to produce the")
    print("bilingual client report (see references/report-template.md).")


if __name__ == "__main__":
    main()
