# Windows Event Log Clearing — Detection and Investigation

## Triage

| | |
|---|---|
| **Alert** | `100130` + `100131` (level 12) — Security and PowerShell/Operational logs cleared on `DESKTOP-VR0EOHC` by `CORP\Administrador` |
| **Verdict** | True Positive — authorized lab simulation |
| **Severity** | High (level 12) |
| **Action taken** | Positive and negative tests validated (Application log stayed at level 5); no containment performed (lab) |
| **Escalate / close** | **Escalate** — anti-forensics; review what the host sent to the SIEM before the clearing |

## 1. Overview

Clearing event logs is one of the most common anti-forensics actions after an intrusion: it removes the evidence of what was executed. This case evaluates native Wazuh coverage and raises severity where native rules under-prioritize the behavior.

## 2. Lab Environment

| Component | Description |
|---|---|
| SIEM | Wazuh 4.14.10 (manager `LAB2`) |
| Endpoint | Windows 10 `DESKTOP-VR0EOHC.corp.local` (agent `windows2`, `192.168.56.108`) |
| Log sources | Security 1102, System 104 |
| Custom rules | [`100130`, `100131`](../../detections/wazuh/100130-100131-log-clearing.xml) |

## 3. Simulation

```powershell
wevtutil cl Security                                    # generates 1102
wevtutil cl "Microsoft-Windows-PowerShell/Operational"  # generates 104
wevtutil cl Application                                 # generates 104 (negative test)
```

## 4. Native Coverage

| Event | Native rule | Level | Assessment |
|---|---|---|---|
| 1102 — Security log cleared | 63103 | 5 | Too low: clearing the Security log is rarely routine |
| 104 — other log cleared | 63104 | 5 | Fine for generic logs, too low for PowerShell/Sysmon |

## 5. Detection Logic

| Rule | Level | Parent | Condition |
|---|---|---|---|
| 100130 | 12 | 63103 | Any Security log clearing |
| 100131 | 12 | 63104 | `win.logFileCleared.channel` matches PowerShell or Sysmon |

## 6. Validation

| Test | Expected | Observed |
|---|---|---|
| Clear Security | 100130 | ✅ 100130 (level 12) |
| Clear PowerShell/Operational | 100131 | ✅ 100131 (level 12) |
| Clear Application (negative) | 63104 only | ✅ 63104 (level 5) |

**Logs (excerpt, relevant fields):** [`logs/alerts-log-clearing.json`](logs/alerts-log-clearing.json)

## 7. Event Analysis

| Field | Value | Use in an investigation |
|---|---|---|
| `logFileCleared.subjectUserName` | Administrador (CORP) | Who cleared the log — a domain admin clearing logs on a workstation is unusual |
| `logFileCleared.subjectLogonId` | 0x2a7284 | Pivot to 4624 for the session origin |
| `logFileCleared.clientProcessId` | 3576 / 7128 | Process that cleared the log (`wevtutil.exe`); with Sysmon, pivot to EID 1 for the parent process |
| `logFileCleared.channel` | Microsoft-Windows-PowerShell/Operational | Which evidence was destroyed |

## 8. Investigation Playbook

1. Check what happened on the host **before** the clearing — alerts from the same agent in the previous hours (logs already forwarded to the SIEM survive local clearing).
2. Identify the session (`subjectLogonId` → 4624) and the process (`clientProcessId`).
3. Validate with the account owner / change management.
4. If unauthorized: treat the host as compromised and preserve what is left (memory, remaining logs).

## 9. False Positives

| Possible false positive | Tuning idea |
|---|---|
| Admin maintenance or troubleshooting | Allow-list maintenance windows / specific accounts |
| Imaging and provisioning scripts | Allow-list provisioning accounts |

## 10. MITRE ATT&CK Mapping

- **T1070.001 – Indicator Removal: Clear Windows Event Logs**

> Key point: because Wazuh forwards events in near real time, everything sent **before** the clearing is preserved in the SIEM. This is one of the main reasons for centralized logging.

All activities were performed in an isolated and authorized lab environment.
