# Password Spraying

## Triage

| | |
|---|---|
| **Alert** | `100190` (level 10) — logon failures across several domain accounts from `192.168.56.114`; related success for `svc.sql` (`92657`, level 6) |
| **Verdict** | True Positive — authorized lab simulation |
| **Severity** | Medium (level 10), raised by the related successful logon |
| **Action taken** | Positive and negative tests validated; no containment performed (lab) |
| **Escalate / close** | **Escalate** — the spray found a valid credential (`svc.sql`) |

| | |
|---|---|
| **Target** | Domain Controller `DC-01.corp.local` (Wazuh agent `AD`) |
| **Attacker** | Kali `192.168.56.114` |
| **Technique** | T1110.003 - Brute Force: Password Spraying |
| **Log source** | Windows Security 4625 (native rule 60122) |
| **Rule** | [100190](../../detections/wazuh/100190-password-spraying.xml) |
| **Result** | ✅ Detected by custom rule 100190 (level 10). ⚠️ The spray succeeded against a reused weak password (`svc.sql`) |

## Scenario

Password spraying is the mirror image of brute force. Instead of many passwords against one account, the attacker tries **one common password against many accounts**, one guess each. This avoids account lockout (no single account passes the failure threshold) and stays quiet. It only takes one user reusing the sprayed password for the attacker to get in.

## Attack

One password (`Verao2026!`) sprayed across six domain accounts from Kali, using `smbclient`:

```bash
for u in joao.teste svc.legado administrador maria.silva ana.costa pedro.lima; do
  smbclient -L //192.168.56.107 -U "CORP\\${u}%Verao2026!"
done
```

Each failed attempt generated a 4625 on the DC. See [logs/spray-pattern.txt](logs/spray-pattern.txt).

## Findings

### 1. The native rules did not flag spraying

Each failure fired native rule **60122** ("Logon Failure", level 5) individually. A tier-1 analyst scanning those one by one would likely treat them as noise. Native rule **60204** ("Multiple Windows Logon Failures") did **not** fire, because it needs 8 failures from a source; a spray with one guess per account stays under that threshold.

The malicious pattern - **many different users, one source IP, one attempt each** - only appears when the failures are correlated. That is the detection gap.

### 2. The spray succeeded, in a separate alert

The sprayed password matched `svc.sql` (which reused the weak `Verao2026!`). That success surfaced as a **different** alert, disconnected from the failures:

```
92657  level 6  Successful Remote Logon - User: svc.sql - NTLM authentication, possible pass-the-hash
```

A real analyst must connect "many failures from IP X" with "a success from IP X" to see that the spray found a valid credential.

## Detection

Rule 100190 correlates 4625 failures (via native 60122) from the **same source IP** with a lower threshold than the native volume rule:

```xml
<rule id="100190" level="10" frequency="4" timeframe="120">
  <if_matched_sid>60122</if_matched_sid>
  <same_field>win.eventdata.ipAddress</same_field>
  ...
</rule>
```

It fires on volume from one source, so it catches spraying **and** brute force. The analyst distinguishes them by the target accounts: many different users = spraying; the same user repeatedly = brute force.

## Tests

- **Positive:** the six-account spray fired 100190 at level 10 with the source IP. ✅
- **Negative:** a single failed logon did **not** fire 100190 (the frequency threshold was not reached). ✅

## Response (playbook)

1. Treat the source IP as hostile; check which accounts it targeted and whether any succeeded (look for a 4624/NTLM success from the same IP, e.g. rule 92657).
2. If an account was hit (here, `svc.sql`), reset its password and review what it accessed afterward.
3. Enforce MFA and block weak/common passwords (Entra Password Protection).
4. Use Conditional Access to block logons from unexpected locations.

## Lessons learned

- Spraying evades per-account lockout and per-account volume rules; detection needs correlation by **source**, not by account.
- Success and failure can land in **different** alerts - correlating them is the analyst's job.
- The real fix is MFA and killing weak passwords, not just detection.
