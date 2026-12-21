# Ticket N1 — Successful logon after brute force on Domain Controller

> The [Windows / AD Brute Force](README.md) case rewritten as the ticket a tier-1 analyst would open and hand to N2.
> Every value comes from the case README or from the alert JSON in [`logs/`](logs/alert-100101-success-after-failures.json). Lab environment, authorized simulation.

| Field | Value |
|---|---|
| **Ticket** | LAB-100101-001 |
| **Status** | Escalated to N2 |
| **Severity** | High (Wazuh level 12) |
| **Verdict** | True Positive |
| **Category** | Credential Access → Initial Access (T1110.001, T1078.002) |
| **Detection** | Wazuh custom rule `100101` — *Successful logon after multiple failures from 192.168.56.114: joao.teste - possible compromised credential* |
| **Alert time** | 2026-12-10 15:52:21 UTC (12:52 UTC-3) |
| **Asset** | `DC-01.corp.local` — Domain Controller, Wazuh agent `AD` (`192.168.56.107`) |
| **Account** | `CORP\joao.teste` (SID `S-1-5-21-2486781078-3099850290-3773521171-1107`) |
| **Source** | `192.168.56.114`, workstation name `KALI` |

## 1. Summary

A burst of failed network logons for `joao.teste` from `192.168.56.114` was followed by a **successful** NTLM logon for the same account from the same source. Failures followed by a success from one source indicate a likely guessed password, so the alert is escalated as a probable compromised credential, not closed as a brute-force attempt.

## 2. Evidence

| # | Observation | Source |
|---|---|---|
| 1 | 30 × Event 4625 for `joao.teste`, logon type 3, NTLM, Status `0xC000006D` / SubStatus `0xC000006A` (bad password) | Native rule `60122`; README §5 |
| 2 | Native rule `60204` (Multiple Windows Logon Failures, level 10) correlated the burst from the same `ipAddress` | README §4 |
| 3 | Event 4624, logon type 3, `NtLmSsp` / NTLM V2, `workstationName` KALI, `ipAddress` 192.168.56.114, Logon ID `0x2c172d` | [`alert-100101-success-after-failures.json`](logs/alert-100101-success-after-failures.json) |
| 4 | In the run documented with screenshots, the success came **38 seconds** after the last failure (Logon ID `0x29B029`) | README §5, [evidence 02](evidence/02-wazuh-4624-success-joao-teste.png) |

## 3. Noise ruled out

Other 4624 events for `Administrador` on the DC in the same window were **not** related: Kerberos, IPv6 link-local source (`fe80::…`), no workstation name — the DC's own activity. The attacker's logon is the one with NTLM + `192.168.56.114` + `KALI` + the account that had just failed. ([evidence 04](evidence/04-noise-administrator-kerberos-ipv6.png))

## 4. Actions taken by N1

- Confirmed the alert against the underlying 4625 / 4624 events.
- Separated the attacker logon from unrelated administrator activity.
- No containment performed (lab).

## 5. Escalation to N2 — recommended next steps

1. Disable or reset `joao.teste`.
2. Review the account's activity after the successful logon (pivot on the Logon ID).
3. Block `192.168.56.114`.
4. Check whether the same source targeted other accounts (distinct `targetUserName` per source).

## 6. Analyst note

The alert JSON (15:52 UTC, Logon ID `0x2c172d`, `firedtimes: 2`) is from the replayed attack described in README §6; the time window and Logon ID in README §5 (17:12–17:14 UTC-3, `0x29B029`) come from the earlier run shown in the screenshots. Both runs show the same pattern; the ticket header uses the alert JSON.
