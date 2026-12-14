# Hardening Checklists

Read this during **Phase 3 — Device Configuration & Hardening Review**. Use the vendor
section that matches the device; fall back to the generic baseline for anything else.
Each item is phrased as the desired secure state — a failing item becomes a finding.

## Table of contents
- Generic baseline (any device)
- MikroTik / RouterOS
- Ubiquiti UniFi
- TP-Link (business / Omada)
- CCTV / NVR / Access control (IoT)

---

## Generic baseline (any device)

- No default or vendor-known credentials; admin password is strong and unique.
- Unused default/guest accounts removed or disabled.
- Firmware/OS is a currently supported version; record running vs latest stable.
- Management interface reachable only from the LAN or a dedicated management VLAN — never
  from the WAN.
- Only encrypted management protocols enabled (SSH, HTTPS). Telnet, HTTP-admin, FTP off.
- SNMP either off, or v3 with auth+priv; never v1/v2c with a "public" community.
- Logging on and sent off-device (syslog / file / Telegram); NTP set for correct timestamps.
- Unused services, ports, and interfaces disabled.
- Config backed up and the backup stored off-device.

---

## MikroTik / RouterOS

- RouterOS updated (check current channel vs installed; note known-vulnerable old versions).
- Default `admin` renamed or replaced; strong password; a separate low-priv account for
  day-to-day.
- **Winbox / API / WWW / SSH / Telnet** restricted: Telnet and API-non-SSL off; Winbox and
  SSH allowed only from trusted source IPs (address-list) and not from WAN.
- `/ip firewall filter`: default-deny inbound on the WAN interface; established/related
  allowed; explicit drop for the rest. `/ip firewall nat` reviewed for unintended forwards.
- **Discovery/exposure**: MAC-server, MAC-Winbox, MAC-Telnet disabled on WAN;
  neighbor discovery limited to LAN; Bandwidth-test server off.
- `/ip service`: disable everything not needed; enable SSL where available.
- UPnP off unless explicitly required.
- `/ip cloud` and DDNS reviewed — know what's exposed. Romon off unless used.
- Firmware (RouterBOOT) matches RouterOS after upgrade.
- Logging to remote syslog; NTP client set.

## Ubiquiti UniFi

- Controller (Network Application / UDM) firmware and device firmware current.
- Strong unique local admin; if using Ubiquiti SSO/remote access, confirm it's intended and
  MFA is on.
- Remote access (Remote Access / WAN management) reviewed — disable if not required.
- Separate SSIDs mapped to separate VLANs (staff / guest / IoT-cameras).
- Guest network uses guest policy with client/LAN isolation.
- WPA2/WPA3, no open or WEP SSIDs; PMF enabled where supported; WPS off.
- Firewall/traffic rules restrict inter-VLAN traffic to only what's needed; IoT/camera VLAN
  cannot initiate to the main LAN.
- Auto-backup enabled and exported off the controller.

## TP-Link (business / Omada)

- Omada controller and device firmware current (avoid EOL consumer models on production).
- Default admin credentials changed; HTTPS management only; remote/cloud management
  reviewed and disabled if not needed.
- VLANs configured for segmentation; guest network isolation on.
- Wi-Fi on WPA2/WPA3, WPS off, strong PSK.
- SSH/Telnet: Telnet off; SSH restricted.
- ACLs restrict management access to a mgmt VLAN/IP range.

## CCTV / NVR / Access control (IoT)

These are the highest-risk devices on many sites — treat carefully (fragile, often
unpatched).

- Default camera/NVR/controller passwords changed on **every** device (not just the NVR).
- Firmware current from the vendor; note EOL devices with known CVEs.
- **Not exposed to the WAN** — no direct port forwards to cameras/NVR/RTSP; remote viewing
  via VPN instead of open ports.
- **Vendor cloud / P2P (e.g. auto cloud relay) disabled** unless explicitly required — it's
  a common outbound backdoor.
- Cameras/access controllers on their **own isolated VLAN**, unable to reach workstations
  or servers.
- ONVIF/RTSP only reachable from the NVR/VMS, not the whole LAN.
- NTP set so footage timestamps are trustworthy (matters for evidence).
- Access-control door controllers: management restricted, config backed up, fail-secure vs
  fail-safe behavior documented.
