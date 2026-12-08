# Sigma Rules

The Wazuh detections in this lab rewritten as **[Sigma](https://github.com/SigmaHQ/sigma)** rules — a vendor-neutral YAML format that converts to Splunk, Microsoft Sentinel/Defender (KQL), Elastic, QRadar and others with `sigma-cli`.

| Sigma rule | Detects | Log source | ATT&CK | Wazuh equivalent |
|---|---|---|---|---|
| [powershell_iex_decode_download](powershell_iex_decode_download.yml) | IEX + Base64 decode / download | PowerShell 4104 (`ps_script`) | T1059.001, T1140 | 100112 |
| [win_security_log_cleared](win_security_log_cleared.yml) | Security log cleared | Security 1102 | T1070.001 | 100130 |
| [win_security_relevant_log_cleared](win_security_relevant_log_cleared.yml) | PowerShell or Sysmon log cleared | System 104 | T1070.001 | 100131 |
| [win_suspicious_scheduled_task](win_suspicious_scheduled_task.yml) | Hidden/encoded scheduled task with interpreter | Security 4698 | T1053.005, T1059.001 | 100141 |
| [win_suspicious_service_install](win_suspicious_service_install.yml) | Service launching a script interpreter | System 7045 | T1543.003, T1059 | 100160 |
| [win_service_user_writable_path](win_service_user_writable_path.yml) | Service binary in a user-writable path | System 7045 | T1543.003 | 100161 |
| [registry_run_key_suspicious](registry_run_key_suspicious.yml) | Run key launching an interpreter | Sysmon 13 (`registry_set`) | T1547.001, T1059 | 100151 |
| [win_defender_realtime_disabled](win_defender_realtime_disabled.yml) | Defender real-time protection disabled | Defender 5001 | T1562.001 | 100132 |
| [win_defender_exclusion_added](win_defender_exclusion_added.yml) | Defender exclusion added | Defender 5007 | T1562.001 | 100133 |
| [ad_new_account_to_domain_admins](ad_new_account_to_domain_admins.yml) | Account created then added to Domain Admins by the same operator within 10 min (**correlation rule**) | Security 4720 → 4728 | T1136.002, T1098 | 100120 |

Splunk conversions: [converted-splunk.md](converted-splunk.md)

## Usage

```bash
pipx install sigma-cli
sigma plugin install splunk
sigma check detections/sigma/*.yml
sigma convert -t splunk -p splunk_windows detections/sigma/win_suspicious_service_install.yml
```

## Translating Wazuh rules to Sigma — lessons learned

| Topic | Wazuh | Sigma |
|---|---|---|
| Where to look | Parent rule (`if_sid`) | `logsource` (`service:` for a log name, `category:` for an activity type such as `registry_set`, `ps_script`) |
| Matching | PCRE2 regex (`(?i)`, lookaheads) | Modifiers (`\|contains`, `\|endswith`), case-insensitive by default; **literal text, not regex** — each variant is listed |
| AND / OR | Multiple `<field>` / regex alternation | Items in a list = OR; blocks combined in `condition` with `and` / `or` / `not` |
| Correlation | `if_matched_sid` + `same_field` + `timeframe` | Sigma correlation rule: `temporal_ordered`, `group-by`, `timespan` |
| Identity | Numeric rule ID | UUID `id` (+ `name` when referenced by a correlation) |

## Notes from the conversion work

- **Pipelines matter.** `splunk_windows` maps native Windows logs; Sysmon-based rules (`registry_set`) also need `-p sysmon`, otherwise the query has no source/EventCode. Always read the generated query.
- **YAML is strict:** `key: value` needs the space after `:`, and indentation defines the structure (4 spaces per level, no tabs).
- **Every selection must be used in `condition`** — an unused selection silently changes the rule's meaning.
- **ATT&CK tag validation:** `sigma check` flagged `attack.t1070.001`, `attack.t1562.001` and the tactic tag `attack.defense-evasion` as invalid against the ATT&CK data bundled with pySigma, consistent with recent ATT&CK reorganizations. Technique tags were kept and will be reviewed against the current ATT&CK release.
- **Dependency conflict:** installing `pysigma-backend-kusto` 1.0.1 downgraded pySigma to 1.5.1 and broke `sigma-cli`. It was removed; KQL conversion is planned for the Microsoft Sentinel phase.
- `win_security_log_cleared` and `win_service_user_writable_path` were rewritten here with new UUIDs; the lab copies used during validation had their own IDs.

All rules were validated with `sigma check` (0 errors).
