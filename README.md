# SIEM Detection Lab: Linux Threat Detection with Splunk

A home SOC lab that monitors a Linux endpoint with Splunk Cloud, simulates real attacker
techniques, and detects each one with custom SPL detection rules mapped to the
MITRE ATT&CK framework.

**Tools:** Splunk Cloud, Splunk Universal Forwarder, Multipass (Ubuntu 22.04), Hydra, MITRE ATT&CK

---

## Overview

I built a small Security Operations Center (SOC) pipeline end to end: a victim Linux host
forwards its authentication and system logs to a Splunk Cloud SIEM, where custom detection
rules trigger alerts when attacker activity appears. I then played the attacker against the
host, confirmed every technique was detected, and summarized the activity in a SOC dashboard.

The goal was to gain hands on **SOC and SIEM experience** (log collection, detection
engineering, alerting, and triage), the way it is done on a real security team.

---

## Architecture

```mermaid
flowchart LR
    A[Attacker<br/>macOS + Hydra] -->|SSH brute force,<br/>account creation,<br/>cron persistence| B[Victim<br/>Ubuntu 22.04 VM]
    B -->|auth.log + syslog| C[Splunk Universal<br/>Forwarder]
    C -->|TLS, port 9997| D[(Splunk Cloud<br/>SIEM)]
    D --> E[SPL Detection Rules]
    E --> F[Scheduled Alerts<br/>Triggered Alerts]
    D --> G[SOC Overview<br/>Dashboard]
```

**Flow:** The attacker (my Mac) targets the victim VM. The victim's logs are shipped by the
Universal Forwarder to Splunk Cloud. SPL rules run on a schedule, fire alerts when they match,
and a dashboard visualizes the activity.

---

## Attack Simulation & Detections

Each attack was executed against the victim host, then detected with a custom SPL rule saved
as a scheduled alert.

| # | Attack | MITRE ATT&CK | Detection Logic | Status |
|---|--------|--------------|-----------------|--------|
| 1 | SSH brute force (Hydra) | **T1110** Brute Force | Count failed logins per source IP; alert at ≥ 5 | ✅ Detected |
| 2 | Backdoor account creation | **T1136.001** Create Account: Local Account | Match `new user` events in auth log | ✅ Detected |
| 3 | Cron job persistence | **T1053.003** Scheduled Task/Job: Cron | Match `crontab ... REPLACE` events | ✅ Detected |
| 4 | Successful SSH login | **T1078** Valid Accounts | Match `Accepted password` events | ✅ Detected |

**Correlation insight:** Detection 1 (many failures from an IP) combined with Detection 4
(a successful login from that same IP) indicates a **successful brute-force compromise** —
the kind of multi-signal story a SOC analyst escalates.

---

## Detection Rules (SPL)

All rules are in [`/detections`](./detections). Example — SSH Brute Force (T1110):

**Detection 1 — SSH Brute Force (T1110):**

```spl
index=main host=victim sourcetype=linux_secure "Failed password"
| rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| stats count by src_ip
| where count >= 5
```

**Detection 2 — New User Account Created (T1136.001):**

```spl
index=main host=victim sourcetype=linux_secure "new user"
| rex "name=(?<new_user>[^,]+)"
| table _time, host, new_user
```

**Detection 3 — Cron Persistence (T1053.003):**

```spl
index=main host=victim sourcetype=syslog crontab REPLACE
| table _time, host, _raw
```

**Detection 4 — Successful SSH Login (T1078):**

```spl
index=main host=victim sourcetype=linux_secure "Accepted password"
| rex "for (?<user>\S+) from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| table _time, host, user, src_ip
```

Each rule is saved as a **scheduled alert** (runs every 5 minutes, triggers when results > 0,
adds to Triggered Alerts) with throttling enabled to prevent alert fatigue.

---

## Dashboard

A single **SOC Overview** dashboard visualizes the activity: failed logins over time, top
attacker IPs, total failed attempts, new accounts created, successful logins, and crontab
modifications.

![SOC Dashboard](./screenshots/11-dashboard.png)

---

## Screenshots

| File | Shows |
|------|-------|
| `01-logs-arriving.png` | Victim logs arriving in Splunk |
| `02-hydra-attack.png` | Hydra brute force cracking the password |
| `03-failed-logins.png` | Failed-password events in Splunk |
| `04-backdoor-user.png` | Backdoor account creation detected |
| `05-cron-persistence.png` | Crontab modification detected |
| `06-08-detections.png` | Each detection search returning results |
| `09-alerts-list.png` | All four alerts enabled |
| `10-triggered-alerts.png` | Alerts firing against the attacks |
| `11-dashboard.png` | SOC Overview dashboard |

---

## What I Learned

- Deploying and configuring a Universal Forwarder to ship logs to a cloud SIEM over TLS
- Writing SPL detections with field extraction (`rex`), aggregation (`stats`), and thresholds
- Turning searches into scheduled alerts and tuning them (throttling to reduce noise)
- Mapping detections to MITRE ATT&CK and reasoning about multi-signal correlation
- Basic incident triage: identifying the attacker IP, affected account, and response steps

## Future Improvements

- Add a second attacker VM to generate multiple source IPs
- Detect privilege-escalation attempts (`sudo` failures / `not in the sudoers file`) — T1548
- Convert detections to vendor-neutral **Sigma** rules for portability
- Manage detections as code (version-controlled `.conf` / YAML) instead of only in the UI
- Automate the lab build with a shell script

---

## Setup Summary

1. Create an Ubuntu 22.04 victim VM with Multipass
2. Enable SSH password auth and create a test user (intentionally weak password)
3. Install the Splunk Universal Forwarder (ARM64 `.deb`) and connect it to Splunk Cloud
4. Monitor `/var/log/auth.log` and `/var/log/syslog`
5. Execute the four attacks from the host
6. Build and save the four detection rules as scheduled alerts
7. Assemble the SOC Overview dashboard
