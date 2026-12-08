# Splunk (SPL) conversions

Generated with `sigma-cli` (pySigma 2.4.0, `pysigma-backend-splunk`) on 2026-12-08:

```bash
sigma convert -t splunk -p splunk_windows <rule>.yml
```

Queries below are the exact output of the conversions run in the lab.

## powershell_iex_decode_download.yml
```spl
(ScriptBlockText IN ("*Invoke-Expression*", "*iex *", "*iex(*")) (ScriptBlockText IN ("*FromBase64String*", "*DownloadString*", "*DownloadFile*", "*Net.WebClient*", "*Invoke-WebRequest*"))
```

## win_security_log_cleared.yml
```spl
source="WinEventLog:Security" EventCode=1102
```

## win_security_relevant_log_cleared.yml
```spl
source="WinEventLog:System" EventCode=104 (Channel IN ("*PowerShell*", "*Sysmon*"))
```

## win_suspicious_scheduled_task.yml
```spl
source="WinEventLog:Security" EventCode=4698 (TaskContent IN ("*powershell*", "*cmd.exe*", "*mshta.exe*", "*rundll32.exe*")) (TaskContent IN ("*-WindowStyle Hidden*", "*-w hidden*", "*-EncodedCommand*", "*-enc *", "*Bypass*", "*DownloadString*", "*http*"))
```

## win_suspicious_service_install.yml
```spl
source="WinEventLog:System" EventCode=7045 (ImagePath IN ("*cmd /c*", "*cmd.exe /c*", "*powershell*", "*pwsh*", "*mshta*", "*rundll32*", "*regsvr32*", "*wscript*", "*cscript*"))
```

## registry_run_key_suspicious.yml (with `splunk_windows` only)
```spl
TargetObject="*\\CurrentVersion\\Run*" (Details IN ("*powershell*", "*cmd /c*", "*cmd.exe /c*", "*mshta*", "*rundll32*", "*wscript*", "*\\Users\\Public\\*", "*\\AppData\\*"))
```
> Note: with only the `splunk_windows` pipeline the query has **no source / EventCode** — that pipeline maps native Windows logs, not Sysmon. Converting with `-p sysmon -p splunk_windows` adds the Sysmon mapping for `registry_set` (Event ID 13).

## win_defender_realtime_disabled.yml
```spl
source="WinEventLog:Microsoft-Windows-Windows Defender/Operational" EventCode=5001
```

## win_defender_exclusion_added.yml
```spl
source="WinEventLog:Microsoft-Windows-Windows Defender/Operational" EventCode=5007 NewValue="*\\Exclusions\\*"
```

## ad_new_account_to_domain_admins.yml (correlation rule)
```spl
| multisearch
[ search source="WinEventLog:Security" EventCode=4720 | eval event_type="ad_account_created" ]
[ search source="WinEventLog:Security" EventCode=4728 TargetSid="*-512" | eval event_type="domain_admins_member_added" ]

| eval _sigma_event_time=_time
| bin _time span=10m
| stats dc(event_type) as event_type_count min(eval(if(event_type="ad_account_created",_sigma_event_time,null()))) as first_ad_account_created min(eval(if(event_type="domain_admins_member_added",_sigma_event_time,null()))) as first_domain_admins_member_added by _time SubjectUserName

| search event_type_count >= 2
| where first_ad_account_created < first_domain_admins_member_added
```
