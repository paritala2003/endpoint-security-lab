# Windows Endpoint (larkspur-win01)

Windows cannot run as a Linux container, so the Windows endpoint is a **cloud
instance** running the Wazuh agent — this keeps the "no local VM" constraint
(it's a cloud host, not a hypervisor on your laptop). Any of these work:

- **AWS EC2** Windows Server 2022 (`t3.medium`, free-tier-ish if short-lived)
- **Azure** Windows Server VM
- A spare Windows host / cloud RDP box

The agent ships **Security event log + process creation + Sysmon + PowerShell
logging** to the manager — exactly the Part B requirement.

## 1. Network
Put the instance in the **same isolated VPC/subnet** as your Docker host (or
peer them). Security group: allow outbound `1514/1515/55000` to the manager IP
**only**. Do **not** expose RDP to 0.0.0.0/0 — restrict to your IP.

## 2. Install Sysmon (advanced telemetry)
```powershell
# Use the SwiftOnSecurity config (acknowledge in your video)
Invoke-WebRequest -Uri https://download.sysinternals.com/files/Sysmon.zip -OutFile Sysmon.zip
Expand-Archive Sysmon.zip -DestinationPath C:\Sysmon
Invoke-WebRequest -Uri https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml -OutFile C:\Sysmon\config.xml
C:\Sysmon\Sysmon64.exe -accepteula -i C:\Sysmon\config.xml
```
Also see `sysmon-config.xml` in this folder for a trimmed lab config.

## 3. Enable PowerShell script-block + module logging
```powershell
$base='HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
New-Item "$base\ScriptBlockLogging" -Force | Out-Null
Set-ItemProperty "$base\ScriptBlockLogging" EnableScriptBlockLogging 1
New-Item "$base\ModuleLogging" -Force | Out-Null
Set-ItemProperty "$base\ModuleLogging" EnableModuleLogging 1
```

## 4. Install + register the Wazuh agent
```powershell
$MANAGER="<manager-public-or-vpc-ip>"
Invoke-WebRequest -Uri https://packages.wazuh.com/4.x/windows/wazuh-agent-4.9.0-1.msi -OutFile wazuh-agent.msi
msiexec.exe /i wazuh-agent.msi /q WAZUH_MANAGER=$MANAGER WAZUH_AGENT_NAME='larkspur-win01'
NET START WazuhSvc
```
Confirm the agent appears in the dashboard (Agents > Active), then run
`../../attack-sim/windows_attacks.ps1` to fire detections 100100 and 100141.

## Intentional weaknesses (document these in the report)
- Local admin with a weak/reused password
- UAC relaxed / Defender real-time off for the test snapshot
- Unrestricted PowerShell execution policy
Re-enable all of these before any production analogue.
