# Kerberoasting Detection

## Triage

| | |
|---|---|
| **Alert** | `100171` (level 14) — service ticket requested for honeypot SPN `svc.sql` by `joao.teste` from `192.168.56.114` |
| **Verdict** | True Positive — authorized lab simulation |
| **Severity** | High (level 14) |
| **Action taken** | Alert validated against the raw events; no containment performed (lab) |
| **Escalate / close** | **Escalate** — treat `joao.teste` and the source IP as compromised; service account passwords need resetting |

| | |
|---|---|
| **Target** | Domain Controller `DC-01.corp.local` (Wazuh agent `AD`) |
| **Attacker** | Kali `192.168.56.114`, domain user `joao.teste` |
| **Technique** | T1558.003 - Steal or Forge Kerberos Tickets: Kerberoasting |
| **Log source** | Windows Security 4769 (Kerberos Service Ticket Operations) |
| **Rules** | [100170 / 100171](../../detections/wazuh/100170-100171-kerberoasting.xml) |
| **Result** | ✅ Detected by honeypot SPN rule 100171 (level 14). ⚠️ Classic RC4 rule 100170 did not fire - see findings |

## Scenario

Any authenticated domain user can request a service ticket for any account with a Service Principal Name (SPN). Part of that ticket is encrypted with the service account's password hash, so the attacker can crack it offline. Weak passwords on service accounts make this a common path to privilege escalation.

## Lab setup

A honeypot service account was created on the DC with a fake SPN and a weak password. No real service uses it:

```powershell
New-ADUser -Name svc.sql -SamAccountName svc.sql -AccountPassword (ConvertTo-SecureString 'Verao2026!' -AsPlainText -Force) -Enabled $true
setspn -A MSSQLSvc/sql01.corp.local:1433 svc.sql
```

Kerberos service ticket auditing enabled:

```powershell
auditpol /set /subcategory:"{0CCE9240-69AE-11D9-BED3-505054503030}" /success:enable /failure:enable
```

## Attack

```bash
impacket-GetUserSPNs CORP.LOCAL/joao.teste -dc-ip 192.168.56.107 -request
```

The tool listed `svc.sql` and returned a crackable TGS hash starting with `$krb5tgs$23$` (etype 23 = RC4-HMAC).

## Findings

### 1. Native rule 92651 hides the events

4769 events reached the manager (`archives.json`) but never appeared as alerts. The custom child of 60106 never matched because native rule **92651 (level 0)** is a sibling child of 60106 that matches first and silences remote successful logons / ticket requests from IPv4 clients. Fix: hang the custom rules from both parents:

```xml
<if_sid>60106, 92651</if_sid>
```

**Visibility gap worth noting:** with the default ruleset, every 4769 from a network client is dropped at level 0.

### 2. The RC4 field did not reflect the attack

The classic detection is "4769 with `ticketEncryptionType 0x17` (RC4) for a non-machine account". In this lab:

| Evidence | Value |
|---|---|
| Hash returned to the attacker | `$krb5tgs$23$` (RC4) |
| `ticketEncryptionType` in all 6 logged 4769 events | `0x12` (AES256) |
| `ticketOptions` | `0x40810010` in every run |

The logged encryption type did not match what the attacker received. The root cause was not confirmed. **Rule 100170 would never fire here**, which is exactly why detections must be tested against the real attack instead of trusted from theory.

`ticketOptions 0x40810010` was consistent across runs, but legitimate clients use similar values, so it is kept as a hunting/correlation indicator, not a standalone rule.

### 3. Honeypot SPN is encryption-independent

Rule 100171 alerts on any ticket request for `svc.sql`. Since no legitimate service uses the account, false positives should be near zero and the rule does not depend on the encryption field.

## Alert

```
rule.id: 100171   level: 14
Kerberos service ticket requested for honeypot SPN account svc.sql by joao.teste@CORP.LOCAL
from ::ffff:192.168.56.114 (encryption 0x12) - likely Kerberoasting
```

Full alert: [logs/alert-100171-honey-spn.json](logs/alert-100171-honey-spn.json)

## Response (playbook)

1. Identify the requesting account (`targetUserName`) and source IP - treat both as compromised.
2. Check other 4769 events from the same source in the same window (enumeration of several SPNs).
3. Reset passwords of all real service accounts with SPNs; use long random passwords or gMSA.
4. Enforce AES-only on service accounts (`msDS-SupportedEncryptionTypes`).

## Lessons learned

- A level-0 native sibling rule can make a whole event class invisible - check `archives.json` before rewriting a rule.
- The most popular detection for a technique may not work in your environment. Test it.
- Deception (honey accounts) gives high-fidelity alerts that do not depend on fragile fields.
