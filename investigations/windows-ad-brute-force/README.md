# Windows / Active Directory Brute Force Detection and Investigation

## Triage

| | |
|---|---|
| **Alert** | `100101` (level 12) — successful NTLM logon for `joao.teste` from `192.168.56.114` (`KALI`) after 30 failures from the same source |
| **Verdict** | True Positive — authorized lab simulation |
| **Severity** | High (level 12) |
| **Action taken** | Alert validated; attacker logon separated from unrelated `Administrador` Kerberos/IPv6 noise; no containment performed (lab) |
| **Escalate / close** | **Escalate** — likely compromised credential. Ticket version: [`ticket-n1.md`](ticket-n1.md) |

## 1. Overview

This investigation documents a controlled brute-force simulation against a domain account in the homelab's Active Directory environment.

The objective was to generate repeated Windows authentication failures over SMB, collect the resulting security events on the Domain Controller, and answer the key SOC question: **did the attacker eventually get in?**

Unlike the [SSH brute force case](../brute-force/README.md), this exercise focused on Windows Security events (4625 / 4624), the failure-to-success pattern, and building a custom Wazuh correlation rule.

## 2. Lab Environment

| Component | Description |
|---|---|
| SIEM | Wazuh 4.14.10 (manager `LAB2`) |
| Attack Machine | Kali Linux (`192.168.56.114`, workstation name `KALI`) |
| Target System | Windows Server — Domain Controller `DC-01.corp.local` (Wazuh agent `AD`, `192.168.56.107`) |
| Domain | `CORP.LOCAL` (NetBIOS `CORP`) |
| Target Account | `CORP\joao.teste` (lab test user) |
| Protocol | SMB (TCP 445), NTLM authentication |
| Network | VirtualBox Host-Only (`192.168.56.0/24`) |

## 3. Attack Simulation

Repeated SMB authentication attempts with an invalid password were executed from Kali Linux using `smbclient`:

```bash
for i in $(seq 12); do
  smbclient -L //192.168.56.107 -U 'CORP.LOCAL\joao.teste%wrongpass'
done
```

Each attempt returned `NT_STATUS_LOGON_FAILURE`. A final attempt with the valid password succeeded and listed the DC shares (`ADMIN$`, `C$`, `IPC$`, `NETLOGON`, `SYSVOL`):

```bash
smbclient -L //192.168.56.107 -U 'CORP.LOCAL\joao.teste'
```

## 4. Detection and Monitoring

The Wazuh agent on the Domain Controller forwarded the Windows Security events to the manager:

- Each failed logon (Event ID **4625**) was identified by the native Wazuh rule **60122** (group `authentication_failed`).
- The successful logon (Event ID **4624**) was decoded and indexed as `AUDIT_SUCCESS`.
- A correlation alert (identified by the `previous_output` field) was generated during the burst of failures.

The burst of failures is correlated by the native rule **60204 – Multiple Windows Logon Failures (level 10)**, identified by the `previous_output` field of its alert.

A first custom rule (100100) tried to re-detect the brute force and **never fired**: native 60204 matched the same events first (sibling rules are first-match). Since 60204 already covers the brute force, 100100 was **removed** instead of duplicating native coverage.

The custom rule now covers what the native ruleset does not — **the success after the failures**:

- Rule ID: **100101** — [`detections/wazuh/100101-logon-after-failures.xml`](../../detections/wazuh/100101-logon-after-failures.xml)
- Logic: a successful logon (`authentication_success`) for which **60204 fired from the same `ipAddress` in the last 5 minutes**
- Severity: Level 12 — MITRE T1110, T1078
- Result: ✅ fired on 2026-12-10 for `joao.teste` from `192.168.56.114` (KALI), NTLM, logon type 3

**Logs:** [`logs/alert-100101-success-after-failures.json`](logs/alert-100101-success-after-failures.json)

**Evidence:** [`evidence/01-wazuh-4625-failures-from-kali.png`](evidence/01-wazuh-4625-failures-from-kali.png)

## 5. Event Analysis

### Failed logons (4625)

| Field | Observed Value |
|---|---|
| Events | 30 |
| Source IP (`ipAddress`) | 192.168.56.114 |
| Workstation name | KALI |
| Target account | joao.teste |
| Logon type | 3 (network) |
| Authentication package | NTLM |
| Status / SubStatus | `0xC000006D` / `0xC000006A` (bad password) |
| Time window | ~17:12:40 – 17:13:28 (UTC-3) |

### Successful logon (4624)

| Field | Observed Value |
|---|---|
| Time | 17:14:06 (UTC-3) — **38 seconds after the last failure** |
| Source IP (`ipAddress`) | 192.168.56.114 |
| Workstation name | KALI |
| Account | CORP\joao.teste |
| Logon type | 3 (network) |
| Authentication package | NTLM (NTLM V2) |
| Logon ID | `0x29B029` |

**Evidence:**
- [`evidence/02-wazuh-4624-success-joao-teste.png`](evidence/02-wazuh-4624-success-joao-teste.png)
- [`evidence/03-wazuh-4624-success-full-log.png`](evidence/03-wazuh-4624-success-full-log.png)

### Separating signal from noise

During the same window, several 4624 events for `Administrador` appeared on the DC. They were **not related to the attack**: Kerberos authentication, source address IPv6 link-local (`fe80::…`), no workstation name, typical of the DC's own activity and the administrator session.

The attacker's logon is distinguishable by: **NTLM + source 192.168.56.114 + workstation KALI + the same account that had just failed 30 times**.

**Evidence:** [`evidence/04-noise-administrator-kerberos-ipv6.png`](evidence/04-noise-administrator-kerberos-ipv6.png)

## 6. Troubleshooting and Lessons Learned

1. **Hydra over RDP failed** (`all children were disabled due to too many connection errors`). RDP has Network Level Authentication (NLA) enabled by default, and Hydra's `rdp` module doesn't handle it well. **Fix:** switched the attack vector to SMB.
2. **Ports 445/3389 showed as `filtered` from Kali.** Windows Firewall was dropping inbound connections from the attacker. RDP from the physical host worked, which showed that firewall decisions depend on source and network profile — access from one host does not prove access from another.
3. **NetExec timed out** even with port 445 open. `smbclient` worked under the same conditions, isolating the problem to the tool rather than the lab.
4. **Wrong domain name assumption.** Logons failed even with the correct password because the domain prefix was assumed incorrectly. The correct one (`CORP.LOCAL\joao.teste`) was confirmed through the `smbclient` prompt.
5. **The custom correlation rule did not fire,** although all underlying events reached Wazuh. The attack was replayed and the correlation alert inspected: native rule **60204** (`previous_output` present) takes the failures first. Rule 100100 was dropped as redundant, and 100101 was rebuilt on top of 60204 (`if_matched_sid`) — it fired on the first test.

## 7. False Positives and Tuning

| Possible false positive | Tuning idea |
|---|---|
| Service account or scheduled task retrying with an outdated password | Allow-list known service accounts |
| User mistyping their password several times | Combine with logon type and number of failures |
| NAT/proxy concentrating many users behind one IP | Count distinct target accounts per source (also separates password spraying from brute force) |

## 8. Investigation Findings

- **30 failed logons followed by a successful logon from the same source, for the same account, within 38 seconds.**
- In a real environment this sequence indicates a **likely compromised credential**, and the alert should be escalated, not just closed as "brute force attempt".
- Recommended response: disable or reset `joao.teste`, review its activity after logon ID `0x29B029`, block `192.168.56.114`, and check whether the same source targeted other accounts.

## 9. MITRE ATT&CK Mapping

- **T1110.001 – Brute Force: Password Guessing**
- **T1078.002 – Valid Accounts: Domain Accounts** (successful logon after the guessing)

## 10. Conclusion

This exercise covered the full detection workflow on Windows: controlled attack, event collection from a Domain Controller, event analysis, noise separation and rule development.

The most important outcome was not the alert itself but the finding: **the failures were followed by a success**, which turns a "brute force attempt" into a probable account compromise.

All activities were performed in an isolated and authorized lab environment.
