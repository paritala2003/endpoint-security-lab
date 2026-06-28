#!/bin/bash
# Wazuh active-response: disable a local account (lock), with auto-rollback.
# Wazuh passes JSON on stdin (4.x AR API). action = add | delete (delete = rollback).
read INPUT
ACTION=$(echo "$INPUT" | grep -oP '"command"\s*:\s*"\K[^"]+')
USER=$(echo "$INPUT"  | grep -oP '"dstuser"\s*:\s*"\K[^"]+')
[ -z "$USER" ] && USER="compromised"   # fallback target from alert enrichment
LOG=/var/ossec/logs/active-responses.log

if [ "$ACTION" = "add" ]; then
  passwd -l "$USER"   && echo "$(date -u +%FT%TZ) DISABLE-ACCOUNT add user=$USER ok"   >> "$LOG"
else
  passwd -u "$USER"   && echo "$(date -u +%FT%TZ) DISABLE-ACCOUNT delete(rollback) user=$USER ok" >> "$LOG"
fi
exit 0
