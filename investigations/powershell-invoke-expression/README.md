# PowerShell Invoke-Expression Detection

## Triage

| | |
|---|---|
| **Alert** | `100112` (level 12) — `Invoke-Expression` running a Base64-decoded script block (4104) on `windows2` |
| **Verdict** | True Positive — authorized lab simulation |
| **Severity** | High (level 12) |
| **Action taken** | Benign (`100111`, level 6) and malicious (`100112`) tests validated; no containment performed (lab) |
| **Escalate / close** | **Escalate** — decoded code executed in memory; N2 to confirm what ran and what launched PowerShell |

## 1. Overview

This case documents building a detection for PowerShell code executed through `Invoke-Expression` (`IEX`), a technique widely used by attackers to run code that is downloaded or decoded at runtime.

The detection is based on **PowerShell Script Block Logging (Event ID 4104)**, which records the actual code executed — even when it was obfuscated or encoded before execution.

Most of the work was not writing the rule, but **finding where the telemetry pipeline was broken**. That troubleshooting is documented in detail below.

## 2. Lab Environment

| Component | Description |
|---|---|
| SIEM | Wazuh 4.14.10 (manager `LAB2`, `192.168.56.20`) |
| Endpoint | Windows 10 `DESKTOP-VR0EOHC.corp.local` (Wazuh agent `windows2`), domain `CORP.LOCAL` |
| Log source | `Microsoft-Windows-PowerShell/Operational` — Event ID 4104 |
| Custom rule | [`100111`](../../detections/wazuh/100111-powershell-invoke-expression.xml) |

## 3. Simulation

Harmless commands reproducing the attacker pattern were executed on the endpoint:

```powershell
# Simple Invoke-Expression
Invoke-Expression "whoami"

# Attacker-like pattern: decode Base64 and execute
$c = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('Write-Output "soc-lab-test"; whoami'))
Invoke-Expression ([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($c)))
```

## 4. Detection

| Field | Value |
|---|---|
| Rule ID | 100111 |
| Level | 12 |
| Parent rules | 91801 (PowerShell/Operational channel), 91802 |
| Conditions | `win.system.eventID` = 4104 and `scriptBlockText` contains `Invoke-Expression` or `IEX` |
| MITRE | T1059.001 — PowerShell |

Alert generated on `windows2`:

- `rule.description`: *PowerShell script block using Invoke-Expression: Invoke-Expression "whoami"*
- `data.win.system.severityValue`: `VERBOSE`
- `data.win.eventdata.scriptBlockText`: `Invoke-Expression "whoami"`

**Evidence:** [`evidence/01-wazuh-alert-100111.png`](evidence/01-wazuh-alert-100111.png)

## 5. Troubleshooting — finding where the pipeline broke

The detection only worked after checking each stage of the pipeline:

```
1. Windows generates the event   → Event Viewer
2. Agent reads the channel       → agent ossec.conf <localfile>
3. Agent sends to the manager    → TCP 1514
4. Manager receives/decodes      → archives.json (logall_json)
5. Rules evaluate                → rule tree (parent → children)
6. Alert if level > 0            → alerts.json
7. Indexer → Dashboard           → Discover
```

| # | Symptom | Root cause (stage) | Fix |
|---|---|---|---|
| 1 | No 4104 events at all | Script Block Logging disabled (**stage 1**) | Enabled `EnableScriptBlockLogging` |
| 2 | Agent never read the channel — even a catch-all debug rule on 4104 did not fire | `<localfile>` was added in a second `<ossec_config>` block, ignored by the Windows agent (**stage 2**) | Moved it inside the main block; confirmed `Analyzing event log: 'Microsoft-Windows-PowerShell/Operational'` in the agent log |
| 3 | A custom rule attached to an existing native rule did not fire for events matched by a native sibling | Wazuh evaluates sibling rules in order and **the first one that matches wins**. Events containing `FromBase64String` are taken by native rule 91809, so a custom rule that is only a child of 100111 never sees them (**stage 5**) | Attach the higher-severity rule to both paths (`<if_sid>100111, 91809</if_sid>`) |
| 4 | Earlier 4104 alerts were misleading | They came from native rule 91816 (environment variable queries), not from the test command | Always confirm the event in `archives.json` before trusting an alert |

### Key commands used

```bash
# Which agents are connected
sudo /var/ossec/bin/agent_control -l

# Did any PowerShell event reach the manager? (requires logall_json)
sudo grep 'PowerShell/Operational' /var/ossec/logs/archives/archives.json \
  | jq -r '.agent.name + " | eventID " + .data.win.system.eventID' | sort | uniq -c

# How Wazuh decoded the 4104 fields
sudo grep 'PowerShell/Operational' /var/ossec/logs/archives/archives.json \
  | jq -c 'select(.data.win.system.eventID=="4104") | {fields: (.data.win.eventdata | keys)}' | tail -3

# How a native rule is written
sudo grep -rn -A10 'id="91816"' /var/ossec/ruleset/rules/
```

### Lessons learned

- **Diagnose by pipeline stage, not by rewriting the rule.** Every failure here was in a different stage.
- **Discover only shows alerts.** Events matching level-0 rules are processed and silently dropped.
- **Check which rule the real event lands on** (Discover / `alerts.json`) before writing a child rule. Sibling rules are first-match: a native rule can take the event before yours is evaluated.
- **Run `wazuh-analysisd -t` after every change.** A duplicated rule ID makes Wazuh silently keep only the first occurrence.
- **Correct your own hypotheses.** An early theory (field-name case mismatch on `ScriptBlockId`) was disproved when native child 91809 fired; the real cause was the agent not forwarding the channel.
- `archives.json` (`logall_json`) is the source of truth for what the manager receives — enable it only while debugging.

## 6. False Positives and Tuning

`Invoke-Expression` alone is common in legitimate administration scripts and installers. The detection was split into two tiers:

| Rule | Level | Logic | Purpose |
|---|---|---|---|
| [100111](../../detections/wazuh/100111-powershell-invoke-expression.xml) | 6 | Any `Invoke-Expression` / `IEX` in a 4104 script block | Informational — context for hunting |
| [100112](../../detections/wazuh/100112-powershell-iex-decode-download.xml) | 12 | `IEX` **and** decoding/download (`FromBase64String`, `DownloadString`, `Net.WebClient`, `Invoke-WebRequest`) in the same block | Alert — attacker pattern |

### Validation

| Test | Command | Expected | Observed |
|---|---|---|---|
| Benign | `Invoke-Expression "Get-Date"` | 100111 (level 6) | ✅ 100111 |
| Malicious (simulated) | Base64-encode `whoami`, decode and run with `Invoke-Expression` | 100112 (level 12) | ✅ 100112 |

**Evidence:** [`evidence/02-wazuh-alert-100112.png`](evidence/02-wazuh-alert-100112.png)

### Issues found while tuning

1. The malicious test first landed on native rule **91809** ("Base64 decoding method"), not on 100112. Native 91809 is a sibling of 100111, and siblings are first-match, so 100112 (child of 100111 only) never saw the event. **Fix:** `<if_sid>100111, 91809</if_sid>`.
2. The fix still did not work because the rule ID **100112 was defined twice** in `local_rules.xml`. Wazuh keeps only the first occurrence (the old version). **Fix:** removed the old block; `wazuh-analysisd -t` now runs clean.

## 7. MITRE ATT&CK Mapping

- **T1059.001 – Command and Scripting Interpreter: PowerShell**

## 8. Conclusion

The detection is working end-to-end on Script Block Logging events. The main outcome of this exercise was a repeatable method for debugging detections: identify which pipeline stage failed, prove it with data, and only then change the rule.

All activities were performed in an isolated and authorized lab environment.
