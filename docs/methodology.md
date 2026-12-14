# Network Security Audit

A repeatable, professional workflow for auditing the security posture of a network the
technician is authorized to assess. Built around the field reality of a security & networks
technician: mixed vendor gear (MikroTik, UniFi, TP-Link), CCTV / access control on the LAN,
and the need to hand the client a clean, standardized report.

The value of this skill is **structure and completeness** — walking every area in the right
order so nothing is missed, and turning raw findings into a report the client can act on.

---

## Step 0 — Authorization & Scope (do this first, always)

An audit without authorization is not an audit. Before any active scanning, confirm and
record:

1. **Authorization** — Does the user own this network or have written permission (work
   order, contract, signed scope) to assess it? If it's a client site, note the authorizing
   contact and date. If the user cannot confirm authorization, stop and explain that a
   security audit requires it — offer to help draft an authorization/scope statement instead.
2. **Scope** — Which subnets, VLANs, sites, or devices are in scope? Anything explicitly
   out of scope (e.g. a tenant's separate network, production systems that must not be
   touched)?
3. **Window & impact** — Active scanning can disturb fragile devices (old IP cameras, PLCs,
   door controllers). Agree a time window and confirm which devices are sensitive.
4. **Depth** — Passive review only, or active scanning permitted? Credentialed
   (config review with login) or non-credentialed?

Record these answers — they open the report and define what "in scope" means for every
later step.

---

## Audit Workflow

Work through these phases in order. For each phase, gather findings and note severity
(see the rating scale below). Depending on access, some phases are done by **reviewing
device configuration directly** (preferred, most accurate) and some by **observing from
the network** (scanning). Prefer credentialed config review where the user has admin access.

### Phase 1 — Discovery & Inventory
Build the ground truth of what's on the network before judging it.
- Enumerate live hosts on each in-scope subnet (ARP/ping sweep, or pull the DHCP lease
  table and the switch/router client list — often cleaner than scanning).
- For each host record: IP, MAC, hostname, vendor (from MAC OUI), device role
  (router, switch, AP, NVR, camera, door controller, server, workstation, IoT).
- Flag **unknown or unexpected devices** — anything the client can't account for is a
  finding on its own.
- Identify the network's edge (WAN/router), management plane, and any remote-access paths
  (VPN, port forwards, cloud tunnels, TeamViewer-style tools).

### Phase 2 — Exposure & Open Services
Understand what each device is offering, especially toward the internet.
- Per host, identify listening services / open ports. Focus first on management interfaces
  (SSH, Telnet, HTTP/HTTPS admin, Winbox, RDP, VNC) and camera/NVR ports (RTSP, ONVIF,
  vendor apps).
- **Check the WAN edge specifically**: what is reachable from the internet? Enumerate port
  forwards / NAT rules / UPnP-opened ports on the router. Internet-exposed admin panels,
  RDP, Telnet, or camera streams are high-severity findings.
- Note any plaintext management protocols in use (Telnet, HTTP, FTP, SNMP v1/v2c).

### Phase 3 — Device Configuration & Hardening Review
The core of the audit. For each infrastructure device, review against a hardening baseline.
Vendor-specific checklists (MikroTik, UniFi, TP-Link) and a generic baseline are in
[`docs/hardening-checklists.md`](hardening-checklists.md) — **read that file when you reach this phase.**
General checks every device should pass:
- Default / weak / shared admin credentials changed; unused default accounts disabled.
- Firmware / RouterOS / OS up to date; note the running version vs latest stable.
- Management restricted (admin reachable only from LAN/mgmt VLAN, not WAN; strong protocols
  only — SSH/HTTPS not Telnet/HTTP; Winbox restricted by IP).
- Logging enabled and shipped somewhere (syslog / Telegram / file), plus NTP set so
  timestamps are trustworthy.
- Unused services and ports disabled.

### Phase 4 — Firewall, Segmentation & VLANs
- Review firewall rules: default-deny inbound on WAN? Any overly broad allow rules?
- Check segmentation: are cameras / access control / IoT / guest Wi-Fi isolated into their
  own VLANs, or flat on the main LAN? A flat network where a camera can reach a workstation
  is a common, real finding.
- Inter-VLAN rules: is traffic between segments restricted to what's needed?
- Confirm guest network isolation (client isolation on, no LAN access).

### Phase 5 — Wireless Security
- Encryption: WPA2/WPA3 (flag WPA/WEP/open networks). PSK strength.
- Separate SSIDs/VLANs for guest, staff, IoT/cameras.
- WPS disabled. Management-frame protection where supported.
- Rogue / unexpected SSIDs on site.

### Phase 6 — Physical Security & IoT / Surveillance Exposure
Relevant to a security technician's work specifically.
- CCTV / NVR / access controllers: default creds? Firmware current? Exposed to WAN? On an
  isolated VLAN? Vendor cloud/P2P enabled (a common backdoor)?
- Physical access to network gear (racks, PoE switches, unlocked cabinets).
- Ports live in public areas that grant LAN access.

### Phase 7 — Backups, Monitoring & Recovery
- Are device configs backed up (router/switch/AP export, NVR config)? Where, how often,
  are backups offline/immutable?
- Is anyone actually watching the logs/alerts, or just generating them?
- Is there a documented recovery path if a device fails or is compromised?

---

## Severity rating

Rate every finding so the client can prioritize. Use this scale consistently:

- **CRITICAL** — actively exploitable now, high impact (e.g. admin panel or RDP open to the
  internet, default password on an internet-facing device, WEP/open Wi-Fi with LAN access).
- **HIGH** — serious weakness, likely exploited if targeted (e.g. plaintext management,
  no WAN default-deny, cameras flat on the main LAN, unsupported firmware with known CVEs).
- **MEDIUM** — meaningful gap, defense-in-depth (e.g. no log retention, weak PSK,
  missing segmentation for IoT, WPS enabled).
- **LOW / INFO** — hygiene or hardening improvement, low immediate risk (e.g. NTP not set,
  minor firmware lag, verbose banners).

Each finding gets: what it is, where (device/IP), why it matters, severity, and a concrete
remediation step.

---

## Deliverable — the report

Produce the report in clean,
copy-paste-ready sections. Use the standardized template and phrasing in
[`templates/report-template.md`](../templates/report-template.md) — **read and follow it when writing the report.** It opens
with scope/authorization, gives an executive summary a non-technical client can read,
then the findings table by severity, then prioritized remediation. Keep the tone
professional and concise.

If the user wants it as a Word document for the client, export it to Word or PDF
after the content is finalized.

---

## Notes on tooling

- Prefer pulling data the network already has (DHCP leases, ARP tables, controller client
  lists, config exports) over aggressive scanning — it's safer for fragile devices and
  often more complete.
- If active scanning is in scope and the user wants commands, standard read-only discovery
  tooling (host/port discovery, service identification) is appropriate against **in-scope,
  authorized** targets only. Keep scans gentle around cameras, door controllers, and legacy
  gear noted as sensitive in Step 0.
- This skill is for auditing and hardening. It does not cover gaining access to systems the
  user is not authorized to assess.
