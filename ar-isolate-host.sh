#!/bin/bash
# Wazuh active-response: network-isolate the endpoint at its local firewall,
# allowing ONLY the Wazuh manager (so telemetry + un-isolate still work).
# Reversible: action=delete flushes the isolation chain (rollback).
read INPUT
ACTION=$(echo "$INPUT" | grep -oP '"command"\s*:\s*"\K[^"]+')
MGR="${WAZUH_MANAGER:-wazuh-manager}"
LOG=/var/ossec/logs/active-responses.log

if [ "$ACTION" = "add" ]; then
  iptables -N WAZUH_ISO 2>/dev/null
  iptables -I WAZUH_ISO -d "$MGR" -j ACCEPT
  iptables -A WAZUH_ISO -j DROP
  iptables -I OUTPUT -j WAZUH_ISO
  iptables -I INPUT  -m state --state ESTABLISHED,RELATED -j ACCEPT
  echo "$(date -u +%FT%TZ) ISOLATE-HOST add mgr=$MGR ok" >> "$LOG"
else
  iptables -D OUTPUT -j WAZUH_ISO 2>/dev/null
  iptables -F WAZUH_ISO 2>/dev/null
  iptables -X WAZUH_ISO 2>/dev/null
  echo "$(date -u +%FT%TZ) ISOLATE-HOST delete(rollback) ok" >> "$LOG"
fi
exit 0
