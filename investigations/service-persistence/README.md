# Malicious Service Installation — Detection and Investigation

## Triage

| | |
|---|---|
| **Alert** | `100160` (level 13) — service `WinDefendHelper` runs `cmd.exe /c powershell -w hidden` as LocalSystem on `DESKTOP-VR0EOHC` (plus `100161`, level 10, for `UpdaterSvc` in `C:\Users\Public`) |
| **Verdict** | True Positive — authorized lab simulation |
| **Severity** | High (level 13) |
| **Action taken** | Positive and negative tests validated (System32 service stayed at 61138, level 5); no containment performed (lab) |
| **Escalate / close** | **Escalate** — LocalSystem persistence; 7045 does not record who installed it |

## 1. Overview

Installing a Windows service is a classic persistence and privilege-escalation technique: services start automatically and run as **LocalSystem**. Attackers often register a "service" whose binary path is actually a command line (`cmd /c powershell ...`), or a binary dropped in a user-writable folder.

## 2. Lab Environment

| Component | Description |
|---|---|
| SIEM | Wazuh 4.14.10 (manager `LAB2`) |
| Endpoint | Windows 10 `DESKTOP-VR0EOHC.corp.local` (agent `windows2`, `192.168.56.108`) |
| Log source | System 7045 (Service Control Manager) |
| Custom rules | [`100160`, `100161`](../../detections/wazuh/100160-100161-service-install.xml) |

## 3. Simulation

```powershell
# Positive: fake "Defender helper" whose binary is a hidden PowerShell command
New-Service -Name "WinDefendHelper" -BinaryPathName "cmd.exe /c powershell -w hidden -c whoami" -StartupType Manual
# Positive: binary in a user-writable folder
New-Service -Name "UpdaterSvc" -BinaryPathName "C:\Users\Public\updater.exe" -StartupType Manual
# Negative: binary in System32
New-Service -Name "LabNormalSvc" -BinaryPathName "C:\Windows\System32\notepad.exe" -StartupType Manual
```

Services created before the rules were loaded were deleted and recreated, so the test reflects the loaded ruleset.

## 4. Native Coverage

| Event | Native rule | Level | Assessment |
|---|---|---|---|
| 7045 — service installed | 61138 | 5 | Same level for every service; no inspection of the image path |

## 5. Detection Logic

| Rule | Level | Parent | Condition on `win.eventdata.imagePath` |
|---|---|---|---|
| 100160 | 13 | 61138 | Runs a script interpreter (`cmd /c`, powershell, pwsh, mshta, rundll32, regsvr32, wscript, cscript) |
| 100161 | 10 | 61138 | Binary under `\Users\`, `\Temp\`, `\AppData\` or `\ProgramData\` |

## 6. Validation

| Service | imagePath | Expected | Observed |
|---|---|---|---|
| WinDefendHelper | `cmd.exe /c powershell -w hidden -c whoami` | 100160 | ✅ 100160 (level 13) |
| UpdaterSvc | `C:\Users\Public\updater.exe` | 100161 | ✅ 100161 (level 10) |
| LabNormalSvc (negative) | `C:\Windows\System32\notepad.exe` | 61138 only | ✅ 61138 (level 5) |

**Logs (excerpt, relevant fields):** [`logs/alerts-service-excerpt.json`](logs/alerts-service-excerpt.json)

## 7. Event Analysis

| Field | Value (WinDefendHelper) | Why it matters |
|---|---|---|
| `serviceName` | WinDefendHelper | Masquerades as a Microsoft Defender component |
| `imagePath` | cmd.exe /c powershell -w hidden -c whoami | A command line, not a service binary |
| `accountName` | LocalSystem | Highest privilege on the host |
| `startType` | iniciar demanda (manual) | An attacker would usually set auto-start |

7045 does **not** record who installed the service. To attribute it, correlate with the Security log (4697, if "Security System Extension" auditing is enabled) or with Sysmon process creation of `sc.exe` / `New-Service`.

## 8. Investigation Playbook

1. Review `imagePath` and `accountName`.
2. Find who created it: 4697 or Sysmon EID 1 (`sc.exe create`, `powershell New-Service`) around the same time.
3. Check whether the service started (7036) and what it spawned (Sysmon EID 1, parent `services.exe`).
4. Contain: stop and delete the service, collect the binary/script, hunt for the same service name on other hosts.

## 9. False Positives

| Possible false positive | Tuning idea |
|---|---|
| Legitimate software installing services from `ProgramData` | Allow-list known vendors/paths (100161 is level 10 for this reason) |
| Admin wrappers using `cmd /c` | Allow-list by service name after validation |

## 10. MITRE ATT&CK Mapping

- **T1543.003 – Create or Modify System Process: Windows Service**
- **T1059 – Command and Scripting Interpreter**

All activities were performed in an isolated and authorized lab environment.
