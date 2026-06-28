# Benign attacker-signal generator for the Windows endpoint (run as admin).
# NO real malware. Maps to detections 100100 / 100141.

# T1059.001 - encoded / download-cradle PowerShell (benign payload = calc echo)
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('Write-Output "sim-encoded-exec"'))
powershell.exe -nop -w hidden -enc $enc
powershell.exe -Command "IEX (New-Object Net.WebClient)" 2>$null  # cradle pattern only

# T1547.001 - persistence via Run key (benign value, cleaned up after)
New-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' `
  -Name 'LarkspurSim' -Value 'C:\Windows\System32\calc.exe' -PropertyType String -Force

Write-Output "Done. Check Wazuh for detections 100100 and 100141."
# Cleanup: Remove-ItemProperty HKCU:\...\Run -Name LarkspurSim
