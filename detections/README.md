# Detections

Custom detection rules developed and tested in the homelab.

## Sigma

Vendor-neutral versions of these detections (convertible to Splunk, Sentinel, Elastic...): [sigma/](sigma/README.md)

## Wazuh

Rules are deployed to `/var/ossec/etc/rules/local_rules.xml` on the Wazuh manager, followed by `sudo systemctl restart wazuh-manager`.

| ID | Detection | Log source | ATT&CK | Status | Investigation |
|---|---|---|---|---|---|
| [100101](wazuh/100101-logon-after-failures.xml) | Successful logon after native brute-force correlation 60204, same source IP, within 5 min | Windows Security 4625 → 4624 | T1110, T1078 | ✅ Tested — detected | [Windows / AD Brute Force](../investigations/windows-ad-brute-force/README.md) |
| [100111](wazuh/100111-powershell-invoke-expression.xml) | PowerShell script block using Invoke-Expression (informational, level 6) | PowerShell/Operational 4104 | T1059.001 | ✅ Tested — detected | [PowerShell Invoke-Expression](../investigations/powershell-invoke-expression/README.md) |
| [100112](wazuh/100112-powershell-iex-decode-download.xml) | Invoke-Expression combined with decoding/download (level 12) | PowerShell/Operational 4104 | T1059.001, T1140, T1105 | ✅ Tested — detected, benign case not alerted | [PowerShell Invoke-Expression](../investigations/powershell-invoke-expression/README.md) |
| [100120](wazuh/100120-new-account-added-to-domain-admins.xml) | New account added to Domain Admins shortly after creation (same operator, 10 min) | Windows Security 4720 → 4728 | T1136.002, T1098 | ✅ Tested — detected | [New Account Added to Domain Admins](../investigations/ad-privileged-account-creation/README.md) |
| [100130](wazuh/100130-100131-log-clearing.xml) | Security audit log cleared (escalates native 63103) | Security 1102 | T1070.001 | ✅ Tested — detected | [Log Clearing](../investigations/log-clearing/README.md) |
| [100131](wazuh/100130-100131-log-clearing.xml) | PowerShell or Sysmon log cleared (escalates native 63104) | System 104 | T1070.001 | ✅ Tested — detected, negative case validated | [Log Clearing](../investigations/log-clearing/README.md) |
| [100140](wazuh/100140-100141-scheduled-task.xml) | Scheduled task running a script interpreter/LOLBin | Security 4698 | T1053.005 | ✅ Tested | [Scheduled Task Persistence](../investigations/scheduled-task-persistence/README.md) |
| [100141](wazuh/100140-100141-scheduled-task.xml) | Scheduled task with hidden/encoded/download arguments | Security 4698 | T1053.005, T1059.001 | ✅ Tested — detected, negative case validated | [Scheduled Task Persistence](../investigations/scheduled-task-persistence/README.md) |
| [100160](wazuh/100160-100161-service-install.xml) | Service installed running a script interpreter | System 7045 | T1543.003, T1059 | ✅ Tested — detected | [Malicious Service Installation](../investigations/service-persistence/README.md) |
| [100161](wazuh/100160-100161-service-install.xml) | Service installed from a user-writable path | System 7045 | T1543.003 | ✅ Tested — detected, negative case validated | [Malicious Service Installation](../investigations/service-persistence/README.md) |
| [100150](wazuh/100150-100151-run-key.xml) | Registry Run key value set (informational) | Sysmon 13 | T1547.001 | ✅ Tested | [Registry Run Key Persistence](../investigations/run-key-persistence/README.md) |
| [100151](wazuh/100150-100151-run-key.xml) | Run key launching an interpreter or user-writable binary | Sysmon 13 | T1547.001, T1059 | ✅ Tested — detected, negative case validated | [Registry Run Key Persistence](../investigations/run-key-persistence/README.md) |
| [100132](wazuh/100132-100133-defender-tampering.xml) | Microsoft Defender real-time protection disabled | Defender 5001 | T1562.001 | ✅ Tested — detected | [Defender Tampering](../investigations/defender-tampering/README.md) |
| [100133](wazuh/100132-100133-defender-tampering.xml) | Microsoft Defender exclusion added | Defender 5007 | T1562.001 | ✅ Tested — detected, negative cases validated | [Defender Tampering](../investigations/defender-tampering/README.md) |
| [100170](wazuh/100170-100171-kerberoasting.xml) | RC4 (0x17) service ticket for a user account (classic Kerberoasting) | Security 4769 | T1558.003 | ⚠️ Not firing in this lab — logged encryption was 0x12 while attacker got RC4 | [Kerberoasting](../investigations/kerberoasting/README.md) |
| [100171](wazuh/100170-100171-kerberoasting.xml) | Service ticket requested for honeypot SPN account | Security 4769 | T1558.003 | ✅ Tested — detected | [Kerberoasting](../investigations/kerberoasting/README.md) |
| [100190](wazuh/100190-password-spraying.xml) | Multiple logon failures from the same source (password spraying / brute force) | Security 4625 | T1110.003 | ✅ Tested — detected, negative case validated | [Password Spraying](../investigations/password-spraying/README.md) |
