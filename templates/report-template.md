# Network Security Audit Report — Template

Fill the fields in [brackets]. Order findings by severity (CRITICAL → HIGH → MEDIUM → LOW). Every finding must have a concrete remediation.

```
NETWORK SECURITY AUDIT REPORT

Client: [name / site]
Audit date: [date]
Technician: [name]
Authorization: [confirmed by — name/document/date]
Scope: [in-scope subnets / VLANs / devices]
Out of scope: [what was excluded]

1. EXECUTIVE SUMMARY
[2–4 plain-language sentences: overall posture, number of findings by severity,
the single most urgent item.]

2. FINDINGS
In order of severity:

[SEVERITY] — [Finding title]
  Device/IP: [where]
  Description: [what was found]
  Risk: [why it matters]
  Remediation: [specific action]

[repeat per finding]

3. RECOMMENDED ACTIONS (Prioritized)
  Immediate: [critical findings]
  Soon:      [high / medium severity]
  Improvements: [low severity / hardening]

4. DEVICE INVENTORY (optional, appendix)
[table: IP | MAC | Device | Role | Notes]
```

## Severity labels

- CRITICAL
- HIGH
- MEDIUM
- LOW / INFO
