# 🛡️ SOC Home Lab — Detection Engineering

Hands-on SOC lab where I attack my own Active Directory environment, check whether the telemetry arrives, write detections, test them against the real attack and document every investigation — **including what didn't work**.

![Wazuh](https://img.shields.io/badge/SIEM-Wazuh%204.14-blue)
![Sigma](https://img.shields.io/badge/Rules-Sigma-purple)
![MITRE ATT&CK](https://img.shields.io/badge/Mapped%20to-MITRE%20ATT%26CK-red)
![Status](https://img.shields.io/badge/Status-Active-brightgreen)

## 📊 At a glance

| | |
|---|---|
| **Custom Wazuh rules** | 17 ([index](detections/README.md)) — 16 confirmed firing against the real attack |
| **Sigma rules** | 10, validated with `sigma check` and converted to Splunk SPL with `sigma-cli` (conversions only, not run in a Splunk instance) ([sigma/](detections/sigma/README.md)) |
| **Documented investigations** | 12 (below) |
| **ATT&CK techniques covered** | Brute Force, Valid Accounts, PowerShell, Account Creation, Log Clearing, Scheduled Task, Service, Run Key, Defender Tampering, Kerberoasting, Password Spraying, Pass-the-Hash |

## 🔎 Investigations

Each case opens with a 5-line **triage block** (alert, verdict, severity, action taken, escalate/close), the way a tier-1 analyst would record it. Severity follows the Wazuh rule level: Low 0–6, Medium 7–11, High 12–14, Critical 15. The [Windows / AD Brute Force](investigations/windows-ad-brute-force/ticket-n1.md) case is also written as a full **N1 ticket**.

| Case | Target | Key finding | ATT&CK |
|---|---|---|---|
| [SSH Brute Force](investigations/brute-force/README.md) | Ubuntu Server (SSH) | 3,144 authentication failures from a single source, detected by native Wazuh rules | T1110.001 |
| [Windows / AD Brute Force](investigations/windows-ad-brute-force/README.md) | Domain Controller (SMB) | 30 failed logons followed by a successful logon from the same source 38 seconds later — likely compromised credential | T1110.001, T1078.002 |
| [PowerShell Invoke-Expression](investigations/powershell-invoke-expression/README.md) | Windows 10 endpoint (Script Block Logging) | Custom rule detecting `Invoke-Expression` in 4104 events; root cause analysis of a broken telemetry pipeline (native parent rule never matched) | T1059.001 |
| [New Account Added to Domain Admins](investigations/ad-privileged-account-creation/README.md) | Domain Controller (Security log) | Correlation of account creation (4720) and Domain Admins membership (4728) by the same operator within 10 minutes; native coverage checked first | T1136.002, T1098 |
| [Windows Event Log Clearing](investigations/log-clearing/README.md) | Windows 10 endpoint | Native rules rated log clearing at level 5; escalated Security and PowerShell/Sysmon log clearing to level 12 with positive and negative tests | T1070.001 |
| [Scheduled Task Persistence](investigations/scheduled-task-persistence/README.md) | Windows 10 endpoint | Hidden PowerShell task running as SYSTEM at logon detected at level 13 (native: level 4); legitimate task not escalated | T1053.005, T1059.001 |
| [Malicious Service Installation](investigations/service-persistence/README.md) | Windows 10 endpoint | Fake "WinDefendHelper" service running hidden PowerShell detected at level 13 (native: level 5); user-writable path detected; System32 binary not escalated | T1543.003, T1059 |
| [Registry Run Key Persistence](investigations/run-key-persistence/README.md) | Windows 10 endpoint (Sysmon) | Fake "OneDriveUpdate" Run key launching hidden PowerShell detected at level 13; required fixing the Sysmon config and handling doubled backslashes in decoded fields | T1547.001, T1059 |
| [Microsoft Defender Tampering](investigations/defender-tampering/README.md) | Windows 10 endpoint (Defender log) | Real-time protection disabled and path exclusion added, both escalated from level 5 to 12; configuration changes and signature updates not escalated | T1562.001 |
| [Kerberoasting](investigations/kerberoasting/README.md) | Domain Controller (Security 4769) | Honeypot SPN account detected the attack at level 14; classic RC4 detection failed (logged 0x12 vs RC4 hash) and native rule 92651 silenced all network 4769 events | T1558.003 |
| [Password Spraying](investigations/password-spraying/README.md) | Domain Controller (Security 4625) | One password tried against six accounts stayed under the native volume rule; correlating 4625 failures by source IP (rule 100190) caught it, and the spray found a reused weak password | T1110.003 |
| [Pass-the-Hash](investigations/pass-the-hash/README.md) | Domain Controller (Security 4624 + System 7045) | Dumped NTDS.dit then reused the Administrator hash for a SYSTEM shell; the same technique fired a different native rule than an earlier logon, and the psexec service install alerted at level 12 | T1550.002, T1003.006 |

## 💡 Key findings

Things the lab taught me that you don't get from reading about detections:

- **A native level-0 rule can make an entire event class invisible.** Wazuh rule 92651 silently dropped every remote 4769/4624 event, so my Kerberoasting rule never matched until I found it in `archives.json`. ([Kerberoasting](investigations/kerberoasting/README.md))
- **The most popular detection can fail in your environment.** The classic "4769 with RC4" Kerberoasting rule never fired: the attacker received an RC4 hash, but the DC logged AES (0x12). A honeypot SPN account caught it instead.
- **Sibling rule precedence decides what you see.** Custom rules hung from the wrong native parent never fire; the fix is to attach them to the rule that actually matches first. ([Windows / AD Brute Force](investigations/windows-ad-brute-force/README.md), [PowerShell](investigations/powershell-invoke-expression/README.md))
- **A detection isn't done until the negative case is tested.** Most rules here have a benign case that must *not* alert (legitimate tasks, services, Defender updates).
- **Hunt by behavior, not by rule ID.** The same Pass-the-Hash technique fired native rule 92652 one time and 92657 another, decided by a single field (`workstationName`). A hunt pinned to one rule number would have missed it. ([Pass-the-Hash](investigations/pass-the-hash/README.md))

## 🔁 How I build each detection

1. Generate the event with a controlled attack (Kali / PowerShell).
2. Confirm the telemetry pipeline: Windows event → agent → manager (`archives.json`) → rule → alert.
3. Find which native rule the event lands on.
4. Write a child rule, validate with `wazuh-analysisd -t`.
5. Test positive **and** negative cases.
6. Document the case: timeline, evidence, ATT&CK mapping, lessons learned.
7. Port it to Sigma so it isn't tied to one SIEM.

## 🏗️ Lab infrastructure

| Virtual Machine | Operating System | Purpose |
|---|---|---|
| LAB2 | Ubuntu Server 22.04 | Wazuh manager (SIEM) |
| AD Server | Windows Server | Domain Controller (`corp.local`) |
| Windows 10 / Windows 10 2 | Windows 10 | Monitored endpoints (Sysmon, Script Block Logging) |
| Kali | Kali Linux | Attacker (Impacket, Hydra, NetExec) |
| Network Lab | Ubuntu Server 22.04 | Routing, SSH and firewall |

<img width="1672" height="941" alt="Lab architecture" src="https://github.com/user-attachments/assets/676110a8-96fe-413c-a46d-439a985607a9" />

<details>
<summary>Connected Wazuh agents</summary>

<img width="956" height="735" alt="Wazuh agents" src="https://github.com/user-attachments/assets/80569654-03b4-4bb0-b1a8-4b48af9f8fef" />

</details>

**Telemetry:** Windows Security (advanced audit policy), System, PowerShell/Operational (4104), Sysmon, Microsoft Defender.

## 🧰 Tools

Wazuh · Sigma (`sigma-cli`, pySigma) · Splunk SPL (Sigma conversions) · Sysmon · PowerShell · Active Directory · Kali Linux · Impacket · Hydra · NetExec · Wireshark · VirtualBox

## 🗺️ Roadmap

- [x] Pass-the-Hash / lateral movement
- [x] Password spraying
- [ ] AS-REP Roasting
- [ ] Microsoft Sentinel / KQL versions of the detections
- [ ] LSASS credential access
- [ ] Hypothesis-driven threat hunting

## 📂 Repository structure

```text
SOC-HOMELAB/
├── detections/
│   ├── README.md        # Rule index: ATT&CK, status, investigation
│   ├── wazuh/           # Custom Wazuh rules (local_rules.xml)
│   └── sigma/           # Sigma rules + Splunk conversions
└── investigations/
    └── <case>/
        ├── README.md    # Scenario, timeline, analysis, lessons learned
        ├── evidence/    # Screenshots
        └── logs/        # Exported alerts (JSON)
```

## ⚠️ Disclaimer

Educational project. All attacks run in an isolated lab on systems I own and administer.

---

**Felipe Zucoloto** · [LinkedIn](https://www.linkedin.com/in/felipezucoloto/)
