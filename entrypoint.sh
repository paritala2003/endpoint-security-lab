#!/bin/bash
set -e
# Point agent at the manager and register
sed -i "s|<address>.*</address>|<address>${WAZUH_MANAGER}</address>|" /var/ossec/etc/ossec.conf || true
/var/ossec/bin/agent-auth -m "${WAZUH_MANAGER}" -A "${WAZUH_AGENT_NAME}" || true

# Start telemetry + services
service auditd start    || augenrules --load || true
service ssh start       || true
service nginx start     || true
service cron start      || true
/var/ossec/bin/wazuh-control start

echo "[larkspur-linux01] endpoint up. Tailing agent log..."
tail -F /var/ossec/logs/ossec.log
