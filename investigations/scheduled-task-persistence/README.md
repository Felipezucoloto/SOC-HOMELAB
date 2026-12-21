# Scheduled Task Persistence — Detection and Investigation

## Triage

| | |
|---|---|
| **Alert** | `100141` (level 13) — task `WindowsUpdateCheck` runs hidden PowerShell as SYSTEM at every logon, created by `Administrador` on `DESKTOP-VR0EOHC` |
| **Verdict** | True Positive — authorized lab simulation |
| **Severity** | High (level 13) |
| **Action taken** | Positive and negative tests validated (`AbrirNotas` stayed at 60228, level 4); no containment performed (lab) |
| **Escalate / close** | **Escalate** — SYSTEM persistence with hidden PowerShell under a masquerading name |

## 1. Overview

Scheduled tasks are one of the most common persistence mechanisms on Windows: a task that runs a hidden PowerShell command at every logon, as SYSTEM, survives reboots and blends in with legitimate tasks — especially when given a harmless name.

## 2. Lab Environment

| Component | Description |
|---|---|
| SIEM | Wazuh 4.14.10 (manager `LAB2`) |
| Endpoint | Windows 10 `DESKTOP-VR0EOHC.corp.local` (agent `windows2`, `192.168.56.108`) |
| Log source | Windows Security 4698 |
| Custom rules | [`100140`, `100141`](../../detections/wazuh/100140-100141-scheduled-task.xml) |

## 3. Prerequisite: auditing

Event **4698 is not logged by default**. It depends on the audit subcategory *Other Object Access Events*, enabled by GUID (language-independent):

```powershell
auditpol /set /subcategory:"{0CCE9227-69AE-11D9-BED3-505054503030}" /success:enable
```

## 4. Simulation

```powershell
# Malicious-looking task (positive test): hidden PowerShell, SYSTEM, at every logon, harmless name
$a = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-WindowStyle Hidden -Command whoami"
Register-ScheduledTask -TaskName "WindowsUpdateCheck" -Action $a -Trigger (New-ScheduledTaskTrigger -AtLogOn) -User "SYSTEM" -Force

# Legitimate-looking task (negative test)
$b = New-ScheduledTaskAction -Execute "notepad.exe"
Register-ScheduledTask -TaskName "AbrirNotas" -Action $b -Trigger (New-ScheduledTaskTrigger -Daily -At 9am) -Force
```

`schtasks /create` with nested quotes failed under PowerShell argument parsing; the native `Register-ScheduledTask` cmdlets were used instead.

## 5. Native Coverage

| Event | Native rule | Level | Assessment |
|---|---|---|---|
| 4698 — scheduled task created | 60228 | 4 | Every task gets the same low level; a malicious task is lost among routine ones |

## 6. Detection Logic

| Rule | Level | Parent | Condition on `win.eventdata.taskContent` |
|---|---|---|---|
| 100140 | 10 | 60228 | Runs an interpreter/LOLBin (powershell, cmd, mshta, rundll32, regsvr32, wscript, cscript, certutil, bitsadmin) |
| 100141 | 13 | 100140 | Also uses hiding/encoding/download (`-WindowStyle Hidden`, `-enc`, `Bypass`, `DownloadString`, `Invoke-WebRequest`, `http`) |

`taskContent` arrives **HTML-escaped** (`&lt;Command&gt;powershell.exe&lt;/Command&gt;`), so the patterns match the words, not the XML tags.

## 7. Validation

| Test | Expected | Observed |
|---|---|---|
| `WindowsUpdateCheck` — powershell, hidden, SYSTEM, at logon | 100141 | ✅ 100141 (level 13) |
| `AbrirNotas` — notepad, daily (negative) | 60228 only | ✅ 60228 (level 4) |

A first positive attempt landed on 60228 because the task was created **before** the custom rules were loaded — always confirm event time vs. rule load time.

**Logs:** [`logs/alert-100141-positive.json`](logs/alert-100141-positive.json) · [`logs/alert-60228-negative.json`](logs/alert-60228-negative.json)

## 8. Event Analysis (positive)

| Field | Value | Why it matters |
|---|---|---|
| `taskName` | \WindowsUpdateCheck | Masquerading name |
| `Command` / `Arguments` | powershell.exe `-WindowStyle Hidden -Command whoami` | Hidden interpreter execution |
| `UserId` | SYSTEM | Runs with highest privilege |
| Trigger | LogonTrigger | Executes at every logon (persistence) |
| `subjectUserName` / `subjectLogonId` | Administrador / 0x2a7284 | Who created it; pivot to the session |

## 9. Investigation Playbook

1. Review the full `taskContent`: command, arguments, run-as user, trigger.
2. Pivot on `subjectLogonId` to find how the creator logged on (4624).
3. Check whether the task already ran (Task Scheduler Operational log, Sysmon EID 1 with parent `svchost.exe -k netsvcs`).
4. Contain: disable/delete the task, collect the referenced script/binary, review other persistence points.

## 10. False Positives

| Possible false positive | Tuning idea |
|---|---|
| Software updaters and admin scripts using PowerShell | Allow-list known task names/paths and signed binaries |
| Management tools (SCCM/Intune) | Allow-list by creator account |

## 11. MITRE ATT&CK Mapping

- **T1053.005 – Scheduled Task/Job: Scheduled Task**
- **T1059.001 – Command and Scripting Interpreter: PowerShell**

All activities were performed in an isolated and authorized lab environment.
