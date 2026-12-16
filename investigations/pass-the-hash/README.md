# Pass-the-Hash

## Triage

| | |
|---|---|
| **Alert** | `92650` (level 12) — psexec-style service `tHaI` running `%systemroot%\nBFbYNHi.exe` on `DC-01`, after `92652` NTLM type 3 logon as `administrador` from `192.168.56.114` |
| **Verdict** | True Positive — authorized lab simulation |
| **Severity** | High (level 12) — SYSTEM shell on a Domain Controller |
| **Action taken** | Alert validated against the raw events; no containment performed (lab) |
| **Escalate / close** | **Escalate immediately** — NTDS hashes were dumped and reused: treat as full domain compromise |

| | |
|---|---|
| **Target** | Domain Controller `DC-01.corp.local` (Wazuh agent `AD`) |
| **Attacker** | Kali `192.168.56.114` |
| **Technique** | T1550.002 - Use Alternate Authentication Material: Pass the Hash (preceded by T1003.006 DCSync / NTDS extraction) |
| **Log source** | Windows Security 4624 (logon) + System 7045 (service install) |
| **Rules** | Native `92652`, `92650`, `92657` (no custom rule needed) |
| **Result** | ✅ Detected by native rules — the service install fired at **level 12** |

## Scenario

Pass-the-Hash abuses NTLM: the password **hash** works as the credential itself, so an attacker who steals a hash can authenticate without ever cracking the password. It is a **lateral movement** technique — it comes *after* an attacker already has privileged access somewhere, not as a first step.

This case chains two techniques: first dumping the domain hashes from the Domain Controller, then reusing the Administrator hash to get a SYSTEM shell on the DC without a password.

## Attack

### 1. Extract the hashes (NTDS.dit, via DRSUAPI)

With an already-compromised privileged credential, Impacket `secretsdump` pulls the hashes straight from the Active Directory database on the DC — the same mechanism as DCSync:

```bash
impacket-secretsdump CORP.LOCAL/administrador:'<password>'@192.168.56.107
```

This returns NTLM hashes for **every** domain account (`krbtgt`, service accounts, machine accounts, users). It does **not** return plaintext passwords — the directory does not store them reversibly. That is exactly why Pass-the-Hash matters: the hash is enough.

> **NTDS.dit vs LSASS** — a common point of confusion. `secretsdump` against a DC reads **NTDS.dit**, the central AD database holding every domain account. `mimikatz` on a single host reads **LSASS**, the in-memory credentials of whoever is logged on to *that* machine. Different source, different artifact.

### 2. Use the hash (Pass-the-Hash)

Authenticate to the DC with only the Administrator NT hash — no password anywhere:

```bash
impacket-psexec CORP.LOCAL/administrador@192.168.56.107 \
  -hashes aad3b435b51404eeaad3b435b51404ee:<NT-hash>
```

> The `aad3b435b51404eeaad3b435b51404ee` LM half is the **empty LM hash** (LM disabled, the modern default). Only the NT half is used.

`psexec` uploads a binary to the `ADMIN$` share, installs a service, and runs it as **LocalSystem**, returning a SYSTEM shell. `whoami` inside the shell returns `NT AUTHORITY\SYSTEM` — not `administrador`, because the service runs as SYSTEM, which is higher than the account that authenticated.

See [logs/pth-detection.txt](logs/pth-detection.txt).

## Findings

### 1. The same technique fired two *different* PtH rules

The logon landed on **rule 92652** (`Successful Remote Logon ... possible pass-the-hash`, level 6), the base rule. Earlier in the lab, an identical NTLM type-3 logon from the spray landed on **rule 92657** — the *child* rule, which adds a "Possible RDP connection" note. The difference was a single field:

| | `workstationName` | Rule |
|---|---|---|
| psexec PtH (`administrador`) | `-` (empty) | **92652** (base) |
| earlier spray (`svc.sql`) | `KALI` | **92657** (child, adds RDP context) |

**The consequence:** an analyst hunting only for rule `92657` would have *missed* this Pass-the-Hash entirely. Rule IDs are fragile; the behavior is robust. **Hunt by behavior — 4624, logon type 3, NTLM, from an unexpected source — not by a single rule number.**

### 2. Context promoted the service install from noise to critical

The service installation (Event 7045) is the loudest signal. Generic service installs in the lab land on native rule **61138** (level 5). This one escalated to native rule **92650** at **level 12**:

```
92650  level 12  New Windows Service Created to start from windows root path.
                 Suspicious event as the binary may have been dropped using Windows Admin Shares.
```

Same Event ID, very different severity — because the **context** matched: a service (`tHaI`) starting a randomly-named binary (`%systemroot%\nBFbYNHi.exe`) as LocalSystem. The random 4-character service and binary names are a classic psexec fingerprint.

### 3. What was *not* logged — and why it still got caught

The file write to the `ADMIN$` share has **no dedicated event** by default: Windows only logs file-share object access when object-access auditing is enabled, which it is not out of the box. So there is no 4663 for the upload.

But rule 92650 still **inferred** the Admin Share drop from *where* the binary landed (`%systemroot%`), without ever seeing the file-write event. Detection is limited by what is logged — but good rules can reason about the artifacts that *are* logged.

## Detection

No custom rule was written: the native Wazuh ruleset already covers this attack well. The investigation value is in correlation and severity, across three native rules:

| Rule | Level | Event | Meaning |
|---|---|---|---|
| `92652` | 6 | 4624 type 3 NTLM | The hash was used to authenticate |
| `92650` | 12 | 7045 | The psexec service was dropped and started (lateral movement) |
| `60137` | 3 | 4634 | The session was torn down (`exit`) — correlates to the logon by Logon ID |

The strongest single signal is **92650 (level 12)**, not the logon. NTLM logons are plentiful in a legitimate environment; a randomly-named service running from `%systemroot%` as LocalSystem is not.

## Response (playbook)

1. Isolate the target (`DC-01`) — a SYSTEM shell on a Domain Controller is a full-domain compromise; assume the whole directory is exposed.
2. Treat **every** credential in the directory as burned. The attacker ran `secretsdump` — reset `krbtgt` (twice), service accounts, privileged accounts.
3. Correlate the source IP's activity: the logon (92652), the service (92650) and the logoff (60137) are one session; pivot on the Logon ID and the source IP `192.168.56.114`.
4. Hunt the same source for other NTLM type-3 logons to other hosts (lateral movement spread).

## Prevention

- **Protect LSASS and credentials:** Credential Guard, RunAsPPL — raise the bar for the hash theft that precedes PtH.
- **Tiered administration:** privileged accounts never log on to lower-trust machines, so their hash never lands where it can be stolen.
- **LAPS:** unique local-admin passwords stop a single stolen local hash from unlocking the whole fleet.
- **Reduce NTLM:** prefer Kerberos; NTLM is what Pass-the-Hash depends on.

## Lessons learned

- **Hunt by behavior, not by rule ID.** The same technique fired 92652 here and 92657 earlier, decided by one field (`workstationName`). A rule-ID hunt would have missed it.
- **Correlation is timestamp + entity.** The first PtH alerts I found were actually the earlier spray (`svc.sql`, an hour before) — right technique, wrong incident. Always verify the user and the time before assuming an alert is *your* incident.
- **Context sets severity.** A plain 7045 is level 5 noise; the same event from `%systemroot%` via an admin share is level 12. The event is routine; the context is what screams.
- **Detection is bounded by logging.** The `ADMIN$` upload generated no event (object-access auditing off), yet the drop was inferred from where the binary ran.
