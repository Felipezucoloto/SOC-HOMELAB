# SOC-HOMELAB
Multi-VM Cybersecurity Homelab focused on SOC Operations, Wazuh SIEM, Active Directory, Network Security, Threat Detection, and Blue Team practices.
# 🛡️ Cybersecurity Homelab
### SOC Operations | Blue Team | Network Security | Threat Hunting

![Status](https://img.shields.io/badge/Status-In%20Progress-yellow)
![SIEM](https://img.shields.io/badge/SIEM-Wazuh-blue)
![Platform](https://img.shields.io/badge/Platform-VirtualBox-orange)
![Focus](https://img.shields.io/badge/Focus-Blue%20Team-green)

---

## 📌 About the Project

Welcome to my Cybersecurity Homelab!

This project is a multi-VM virtualized environment designed to simulate an enterprise IT infrastructure and develop practical cybersecurity skills.

The lab focuses on Security Operations Center (SOC) activities, Blue Team operations, security monitoring, threat detection, network administration, and incident investigation.

My goal is to gain hands-on experience with real-world security tools, understand attack behaviors, improve detection capabilities, and document practical security investigations.

## 🏗️ Lab Infrastructure

| Virtual Machine | Operating System | Purpose |
|---|---|---|
| LAB2 | Ubuntu Server 22.04 | Wazuh SIEM |
| Kali | Kali Linux | Security Testing |
| Windows 10 | Windows 10 | Endpoint Monitoring |
| Network Lab | Ubuntu Server 22.04 | Routing, Switching, SSH and Firewall |
| AD Server | Windows Server | Active Directory and Domain Services |
| Windows 10 2 | Windows 10 |  Windows Monitoring |

## 🖥️ Lab Architecture

The environment is composed of interconnected virtual machines responsible for different infrastructure and security functions.

<img width="1672" height="941" alt="image" src="https://github.com/user-attachments/assets/676110a8-96fe-413c-a46d-439a985607a9" />


## 🔍 Security Monitoring & SIEM

Centralized security monitoring using Wazuh.

Main activities:

- SIEM deployment and configuration.
- Endpoint integration.
- Log collection and analysis.
- Security alert investigation.
- Custom detection rules.
- File Integrity Monitoring (FIM).
- Threat Hunting.

### Connected Agents

 <img width="956" height="735" alt="Dispositivos" src="https://github.com/user-attachments/assets/80569654-03b4-4bb0-b1a8-4b48af9f8fef" />


## 🪟 Windows Security

Windows security monitoring and Active Directory administration.

- Windows Event Log analysis.
- Sysmon configuration.
- PowerShell logging.
- Advanced Audit Policies.
- Active Directory administration.
- User and Group Management.
- Group Policy Objects (GPO).

## 🌐 Network Infrastructure & Security

Practical network administration and security configuration.

- Routing and Switching.
- VLANs and Network Segmentation.
- Inter-VLAN Routing.
- SSH Administration.
- Firewall Configuration.
- Network Traffic Analysis.
- TCP/IP, DNS and DHCP.

## 🐉 Security Testing

Kali Linux is used for controlled security testing and attack simulation.

- Network Reconnaissance.
- Service Enumeration.
- Authentication Testing.
- Controlled Attack Simulations.
- Detection Validation.

## 🎯 Blue Team & Threat Hunting

- Security Event Analysis.
- Log Correlation.
- MITRE ATT&CK Mapping.
- Detection Engineering.
- Incident Investigation.
- Threat Hunting.
- Security Monitoring Improvements.

## 🧰 Technologies & Tools

- Wazuh SIEM
- Ubuntu Server 22.04
- Kali Linux
- Windows 10
- Windows Server
- Sysmon
- Active Directory
- PowerShell
- Wireshark
- SSH
- VirtualBox

## 🔎 Investigations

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

## 🛠️ Detections

Custom Wazuh rules and their status: [detections/README.md](detections/README.md)

The same detections as vendor-neutral **Sigma** rules, with Splunk conversions: [detections/sigma/](detections/sigma/README.md)

## 📂 Repository Structure

```text
SOC-HOMELAB/
├── detections/
│   ├── README.md          # Rule index (ATT&CK, status, investigation)
│   └── wazuh/             # Custom Wazuh rules (local_rules.xml)
├── investigations/
│   ├── brute-force/              # SSH brute force case
│   └── windows-ad-brute-force/   # Windows / AD brute force case
│       ├── README.md
│       ├── evidence/      # Screenshots
│       └── logs/          # Exported alerts
└── README.md
```


## ⚠️ Disclaimer

This project is intended for educational purposes and authorized security testing only.

All attack simulations and security experiments are conducted within a controlled environment using systems under my administration.

---

**Continuous Learning | Hands-on Practice | Cybersecurity Engineering**
