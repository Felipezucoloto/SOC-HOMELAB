# New Account Added to Domain Admins — Detection and Investigation

## Triage

| | |
|---|---|
| **Alert** | `100120` (level 14) — `administrador` created `svc.backup3` and added it to Domain Admins (SID …-512) within 10 min on `DC-01` |
| **Verdict** | True Positive — authorized lab simulation |
| **Severity** | High (level 14) |
| **Action taken** | Correlation validated against native 60109 (4720) + 60159 (4728); test accounts removed after the exercise |
| **Escalate / close** | **Escalate** — privileged group change: confirm a change ticket and check the operator session (`subjectLogonId 0x15E880F`) |

## 1. Overview

Attackers who gain administrative access to a domain often create a new account and add it to a privileged group to keep access (persistence). This case builds a correlation detection for that sequence on the Domain Controller.

The most important step was **checking native coverage first**: Wazuh already alerts on each event separately, so the value of a custom rule is in the **correlation**, not in re-detecting single events.

## 2. Lab Environment

| Component | Description |
|---|---|
| SIEM | Wazuh 4.14.10 (manager `LAB2`) |
| Target | Domain Controller `DC-01.corp.local` (Wazuh agent `AD`, `192.168.56.107`) |
| Domain | `CORP.LOCAL` (Windows in Portuguese) |
| Log source | Windows Security — 4720, 4728 |
| Custom rule | [`100120`](../../detections/wazuh/100120-new-account-added-to-domain-admins.xml) |

## 3. Simulation

Executed on the DC (PowerShell as administrator):

```powershell
New-ADUser -Name "svc.backup3" -SamAccountName "svc.backup3" `
  -AccountPassword (ConvertTo-SecureString "<lab-password>" -AsPlainText -Force) -Enabled $true

# Domain Admins located by SID (domain SID + -512), language-independent
$g = Get-ADGroup -Identity ((Get-ADDomain).DomainSID.Value + "-512")
Add-ADGroupMember -Identity $g -Members "svc.backup3"
```

Test accounts were removed after the exercise.

## 4. Native Coverage (checked before writing any rule)

| Event | Native rule | Level | Description |
|---|---|---|---|
| 4720 — account created | 60109 | 8 | User account enabled or created |
| 4728 — member added to global group | 60159 | 12 | Domain Admins Group Changed |

Both events were already alerting. A custom rule that only re-detected them would add noise, not value.

## 5. Detection Logic

Individually, both events are routine administration. The suspicious pattern is the **sequence**:

> The same operator creates an account and adds it to Domain Admins within 10 minutes.

| Element | Value |
|---|---|
| Rule | 100120, level 14 |
| Trigger | Native rule 60159 (Domain Admins changed) |
| Correlation | Native rule 60109 (account created) fired within `timeframe="600"` |
| Same field | `win.eventdata.subjectUserName` (the operator) |
| MITRE | T1136.002, T1098 |

## 6. Event Analysis

| Field | Value | Meaning |
|---|---|---|
| `subjectUserName` | administrador | Who performed the change |
| `memberName` | CN=svc.backup3,CN=Users,DC=corp,DC=local | Account added |
| `memberSid` | …-1111 | New account SID |
| `targetUserName` | Administradores do Domínio | Group (localized name) |
| `targetSid` | …-512 | Domain Admins (well-known RID) |
| `subjectLogonId` | 0x15E880F | Session to pivot on during investigation |

Other details observed:
- On 4720 the account appears as **disabled** (UAC `0x11`): `New-ADUser` creates it disabled and enables it afterwards (4722).
- The group name is localized (`Administradores do Domínio`), which is why the simulation and the analysis rely on the **SID ending in -512**, not on the name.

**Logs:** [`logs/alert-100120.json`](logs/alert-100120.json)

## 7. Investigation Playbook (if this fires in production)

1. Was the change expected? Check for a change ticket for the operator (`subjectUserName`).
2. Was the operator's session legitimate? Pivot on `subjectLogonId` → 4624 for the logon source and type.
3. What did the new account do? Search 4624/4768/4769 for the new account's name/SID.
4. Contain if not authorized: disable the new account, remove it from the group, reset the operator's credentials.

## 8. False Positives and Tuning

| Possible false positive | Tuning idea |
|---|---|
| Onboarding of a new administrator | Correlate with change management; allow-list provisioning service accounts |
| Identity management tooling (scripts/IAM) | Allow-list known automation accounts as `subjectUserName` |

## 9. Troubleshooting

- `Get-ADGroup -Filter 'SID -like "*-512"'` returned nothing: AD filters do not support wildcards on SIDs. Fixed by building the exact SID: `(Get-ADDomain).DomainSID.Value + "-512"`.

## 10. MITRE ATT&CK Mapping

- **T1136.002 – Create Account: Domain Account**
- **T1098 – Account Manipulation**

All activities were performed in an isolated and authorized lab environment.
