# Network Security Audit

A structured, repeatable methodology for running an **authorized** security audit and
health check of a small-to-medium business network — built from 30 years of field work in
security systems, CCTV, access control and IP networking.

It walks a technician through every area in the right order, so nothing is missed, and
turns raw findings into a clean report the client can act on.

## What it covers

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
