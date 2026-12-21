# Registry Run Key Persistence — Detection and Investigation

## Triage

| | |
|---|---|
| **Alert** | `100151` (level 13) — Run key `OneDriveUpdate` set to `powershell.exe -w hidden -c whoami` by `CORP\Administrador` on `windows2` |
| **Verdict** | True Positive — authorized lab simulation |
| **Severity** | High (level 13) |
| **Action taken** | Positive and negative tests validated (`LabNotepad` stayed at 100150, level 7); no containment performed (lab) |
| **Escalate / close** | **Escalate** — persistence with hidden PowerShell under a masquerading name |

## 1. Overview

Values under `...\CurrentVersion\Run` are executed at every user logon. Attackers add a value with a name that imitates legitimate software (here `OneDriveUpdate`, next to the real `OneDriveSetup`) pointing to a hidden PowerShell command.

## 2. Lab Environment

| Component | Description |
|---|---|
| SIEM | Wazuh 4.14.10 (manager `LAB2`) |
| Endpoint | Windows 10 `DESKTOP-VR0EOHC.corp.local` (agent `windows2`), Sysmon v15.22 |
| Log source | Sysmon Event ID 13 (Registry value set) |
| Custom rules | [`100150`, `100151`](../../detections/wazuh/100150-100151-run-key.xml) |

## 3. Simulation

```powershell
# Positive: imitates OneDrive, runs hidden PowerShell at logon
Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "OneDriveUpdate" -Value "powershell.exe -w hidden -c whoami"
# Negative: legitimate-looking binary in System32
Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "LabNotepad" -Value "C:\Windows\System32\notepad.exe"
```

## 4. Troubleshooting — pipeline stages

| Stage | Symptom | Cause | Fix |
|---|---|---|---|
| 1 — Windows | No Sysmon EID 13 at all | Sysmon running without registry monitoring rules | Applied a minimal config ([`config/sysmon-lab.xml`](config/sysmon-lab.xml)) — all process creation + Run/RunOnce registry events |
| 1 — Windows | First config attempt had no effect | Config was not actually applied | Located the binary from the service (`Win32_Service.PathName`) and confirmed `Configuration updated` |
| 2 — Agent | `Log file 'Microsoft-Windows-Sysmon/Operational' is duplicated` | The channel was already collected; a second `<localfile>` was added | Restored the agent config backup |
| 4 — Manager | `archives.json` showed `windows2 \| EID 13` | Events were arriving | — |
| 5 — Rules | Nothing in Discover | Events matched native base rule **92300 (level 0)** and no native child | Custom rules attached to 92300 |
| 5 — Rules | Pattern design | Decoded paths contain **doubled backslashes** (`Windows\\CurrentVersion\\Run`) | Patterns use `\\+` |

## 5. Detection Logic

| Rule | Level | Parent | Condition |
|---|---|---|---|
| 100150 | 7 | 92300 | `targetObject` under `\CurrentVersion\Run` or `RunOnce` (informational — installers do this) |
| 100151 | 13 | 100150 | `details` runs an interpreter/LOLBin or a binary in a user-writable path |

## 6. Validation

| Value | details | Expected | Observed |
|---|---|---|---|
| OneDriveUpdate | `powershell.exe -w hidden -c whoami` | 100151 | ✅ 100151 (level 13) |
| LabNotepad (negative) | `C:\Windows\System32\notepad.exe` | 100150 only | ✅ 100150 (level 7) |

**Logs:** [`logs/alert-100151-positive.json`](logs/alert-100151-positive.json) · [`logs/alert-100150-negative.json`](logs/alert-100150-negative.json)

## 7. Event Analysis (positive)

| Field | Value | Why it matters |
|---|---|---|
| `image` | powershell.exe | **Which process** wrote the value — not available in native Windows logs |
| `targetObject` | HKU\…-500\…\CurrentVersion\Run\OneDriveUpdate | Autostart location, user hive of the domain Administrator (RID 500) |
| `details` | powershell.exe -w hidden -c whoami | What will execute at next logon |
| `user` | CORP\Administrador | Who made the change |
| `processGuid` | {b26dae40-…-1600} | Pivot to Sysmon EID 1 for the parent process |

## 8. Investigation Playbook

1. Read `details`: what runs at logon? Is the binary/script present and signed?
2. Pivot on `processGuid` → Sysmon EID 1 to find what launched the writing process.
3. Check other autostart locations (scheduled tasks, services, startup folder) for the same payload.
4. Contain: remove the value, collect the payload, reset the user's credentials if the account was misused.

## 9. False Positives

| Possible false positive | Tuning idea |
|---|---|
| Software installers/updaters writing Run keys | Covered by 100150 at level 7; allow-list signed vendor paths |
| Legitimate tools launched via script hosts | Allow-list by value name and exact command line |

## 10. MITRE ATT&CK Mapping

- **T1547.001 – Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder**
- **T1059 – Command and Scripting Interpreter**

All activities were performed in an isolated and authorized lab environment.
