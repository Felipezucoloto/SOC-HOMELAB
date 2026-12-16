# Microsoft Defender Tampering — Detection and Investigation

## Triage

| | |
|---|---|
| **Alert** | `100132` + `100133` (level 12) — real-time protection disabled and exclusion `C:\Users\Public\Tools2` added on `DESKTOP-VR0EOHC` |
| **Verdict** | True Positive — authorized lab simulation |
| **Severity** | High (level 12) |
| **Action taken** | Positive and negative tests validated (CPU tweak and signature update stayed at level 5); no containment performed (lab) |
| **Escalate / close** | **Escalate** — defense evasion; 5001/5007 do not record who made the change, so attribution needs 4104 / Sysmon correlation |

## 1. Overview

Before running malware, attackers try to blind the antivirus: disabling real-time protection, or — more quietly — adding an **exclusion** so Defender stays "on" but ignores the folder where the payload lives.

## 2. Lab Environment

| Component | Description |
|---|---|
| SIEM | Wazuh 4.14.10 (manager `LAB2`) |
| Endpoint | Windows 10 `DESKTOP-VR0EOHC.corp.local` (agent `windows2`), Defender 4.18.26100.4 |
| Log source | `Microsoft-Windows-Windows Defender/Operational` — 5001, 5007 |
| Custom rules | [`100132`, `100133`](../../detections/wazuh/100132-100133-defender-tampering.xml) |

## 3. Prerequisite: collect the Defender channel

The Wazuh agent does **not** collect the Defender channel by default. It was added inside the main `<ossec_config>` block (with a check to avoid duplicating it):

```xml
<localfile>
  <location>Microsoft-Windows-Windows Defender/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

## 4. Simulation

```powershell
Set-MpPreference -DisableRealtimeMonitoring $true          # 5001 (positive)
Add-MpPreference -ExclusionPath "C:\Users\Public\Tools2"     # 5007 exclusion (positive)
Set-MpPreference -ScanAvgCPULoadFactor 40                     # 5007 non-security change (negative)
```

Tamper Protection was off in the lab (`IsTamperProtected = False`); with it on, these changes are blocked.

## 5. Native Coverage

| Event | Native rule | Level | Assessment |
|---|---|---|---|
| 5001 — real-time protection disabled | 62152 | 5 | Too low; no MITRE mapping |
| 5007 — configuration changed | 62154 | 5 | Same level for an exclusion and for a CPU-usage tweak |

## 6. Detection Logic

| Rule | Level | Parent | Condition |
|---|---|---|---|
| 100132 | 12 | 62152 | Any real-time protection disable |
| 100133 | 12 | 62154 | `win.system.message` contains `\Exclusions\Paths\`, `\Extensions\` or `\Processes\` |

100133 uses `win.system.message` because the decoded field with the new value is named **`new Value` (with a space)**, which is unreliable in rule field names. Patterns use `\\+` for doubled backslashes.

## 7. Validation

| Test | Expected | Observed |
|---|---|---|
| Real-time protection disabled | 100132 | ✅ 100132 (level 12) |
| Exclusion `C:\Users\Public\Tools2` added | 100133 | ✅ 100133 (level 12) |
| CPU load factor changed (negative) | 62154 only | ✅ 62154 (level 5) |
| Signature update (natural negative) | 62154 only | ✅ 62154 (level 5) |

**Logs (excerpt, relevant fields):** [`logs/alerts-defender-excerpt.json`](logs/alerts-defender-excerpt.json)

## 8. Troubleshooting

1. **First positive tests landed on native rules only.** They were generated at 20:09 and 20:15 UTC; the manager restarted with the new rules at 20:17. Event time must be later than the rule load time.
2. **Removing and re-adding the same exclusion produced no 5007.** Defender logs 5007 only when the configuration actually changes. Tests must use a new value (`Tools2`).

## 9. Investigation Notes

- 5001/5007 do **not** record who made the change. Attribution requires correlation: PowerShell 4104 (`Set-MpPreference` / `Add-MpPreference`), Sysmon EID 1, or 4688 around the same time.
- An exclusion path is an IOC in itself: inspect the excluded folder — it usually holds the payload.

## 10. Investigation Playbook

1. Re-enable protection / remove the exclusion.
2. Find who and what changed it (4104, Sysmon 1, 4688 at the same timestamp).
3. Scan and collect the content of any excluded path.
4. Review the host for activity after the change (new services, tasks, Run keys, outbound connections).

## 11. False Positives

| Possible false positive | Tuning idea |
|---|---|
| IT adding exclusions for business software | Allow-list approved paths; require change tickets |
| Troubleshooting sessions disabling real-time protection | Short maintenance windows; still worth an alert |

## 12. MITRE ATT&CK Mapping

- **T1562.001 – Impair Defenses: Disable or Modify Tools**

All activities were performed in an isolated and authorized lab environment.
