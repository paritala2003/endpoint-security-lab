# Detection → MITRE ATT&CK mapping

| Rule ID | Detection | Log source(s) | ATT&CK | Trigger condition | Severity | Auto-remediation |
|--------|-----------|---------------|--------|-------------------|----------|------------------|
| 100100 | Encoded / download-cradle PowerShell | Win EventChannel, Sysmon, PS script-block | T1059.001 | cmdline matches enc/IEX/DownloadString | 12 | — (triage only) |
| 100110 | Credential store read (/etc/shadow) | auditd (key cred_access) | T1003.008 | watch read on shadow/gshadow | 12 | — |
| 100120/121 | SSH brute force → success | sshd auth log (correlation) | T1110.001 | 6 fails/120s + success, same IP | 13 | disable-account (10m, auto-rollback) |
| 100130 | sudoers tampering | auditd (key priv_change) | T1548.003 | write to /etc/sudoers(.d) | 12 | — |
| 100140/141 | Persistence: cron/systemd / Run-key | auditd / Win registry (Sysmon) | T1053.003, T1547.001 | new cron/service/Run-key | 11 | isolate-host (15m, auto-rollback) |
| 100150 | Web service spawns shell | auditd execve (key exec) | T1059.004 | nginx/apache parent → sh child | 12 | kill-process |

Five-plus detections, three+ techniques across Windows and Linux, each with an
investigation pivot (host, user, process, parent, cmdline, srcip are normalised
by Wazuh decoders). False-positive notes and production hardening go in the
report's Discussion section.
