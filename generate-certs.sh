#!/bin/bash
# Generate Wazuh indexer/manager/dashboard certificates using the official tool.
set -e
mkdir -p certs && cd certs
curl -sO https://packages.wazuh.com/4.9/wazuh-certs-tool.sh
curl -sO https://raw.githubusercontent.com/wazuh/wazuh-docker/v4.9.0/single-node/config/certs.yml
bash ./wazuh-certs-tool.sh -A
# flatten into ./certs with the names referenced by docker-compose.yml
cp wazuh-certificates/* . 2>/dev/null || true
echo "Certificates generated in ./certs"
