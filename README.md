# Network Security Audit

A read-only Python toolkit and a structured methodology for running an **authorized**
security audit and health check of a small-to-medium business network — built from 30 years of field work in
security systems, CCTV, access control and IP networking.

It walks a technician through every area in the right order, so nothing is missed, and
turns raw findings into a clean report the client can act on.

## The tools

Five read-only Python scripts in [`scripts/`](scripts). They chain together through JSON files:

```
discover.py  ->  inventory.json  ->  scan_ports.py  ->  ports.json  --+
audit_mikrotik.py  ->  mikrotik.json  --------------------------------+
                                                                      v
                                         analyze.py  ->  findings.json
```

| Script | What it does |
|---|---|
| `discover.py` | Finds live hosts on a subnet, records IP / MAC / vendor, flags unknown devices |
| `scan_ports.py` | Enumerates open ports and services per host, with banner grabbing |
| `audit_mikrotik.py` | Read-only RouterOS hardening review over SSH (Telnet, Winbox exposure, UPnP, firewall) |
| `analyze.py` | Turns raw scan data into severity-rated findings; `--wan-view` escalates exposed admin and camera ports to CRITICAL |
| `run_audit.py` | Runs the whole pipeline, with a mandatory authorization gate |

Uses `nmap` when available and falls back to pure Python, so it runs anywhere, including a
Raspberry Pi on site. Nothing here changes a device or attacks a system.

## Quick start

```bash
pip install -r requirements.txt   # only needed for the MikroTik audit

python3 scripts/run_audit.py 192.168.1.0/24 \
    --authorized-by "Owner / work order #123" \
    --scope "Main office LAN" \
    --out ./audit_2026-12-14
```

Add a read-only router config audit (prompts for the password, never stores it):

```bash
python3 scripts/run_audit.py 192.168.1.0/24 \
    --authorized-by "Owner" --scope "Main LAN" \
    --mikrotik 192.168.1.1 --mt-user admin \
    --out ./audit_2026-12-14
```

The result is `findings.json`: every issue rated CRITICAL / HIGH / MEDIUM / LOW.

## Audit phases

| Phase | Focus |
|---|---|
| 0 | Authorization and scope — confirmed before any scanning |
| 1 | Discovery and device inventory |
| 2 | Exposure and open services, especially at the WAN edge |
| 3 | Device configuration and hardening review |
| 4 | Firewall, segmentation and VLANs |
| 5 | Wireless security |
| 6 | Physical security and CCTV / IoT exposure |
| 7 | Backups, monitoring and recovery |

Every finding is rated **CRITICAL / HIGH / MEDIUM / LOW** and comes with a concrete fix.

## Repository contents

- [`scripts/`](scripts) — the five audit tools
- [`docs/methodology.md`](docs/methodology.md) — the full audit workflow, phase by phase
- [`docs/hardening-checklists.md`](docs/hardening-checklists.md) — hardening baselines for
  generic gear, MikroTik, UniFi, TP-Link Omada, and CCTV / NVR / access control
- [`templates/report-template.md`](templates/report-template.md) — the client report template

## Use responsibly

This material is for **defensive auditing and hardening** of networks you own or have
written permission to assess. It does not cover gaining access to systems you are not
authorized to test.

## Author

Dimos Kallionakis — Senior Security & Networks Technician, Gold Coast, Australia.

## License

MIT — see [LICENSE](LICENSE).
