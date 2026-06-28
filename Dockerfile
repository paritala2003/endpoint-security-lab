FROM ubuntu:22.04

# ---------------------------------------------------------------------------
# Larkspur Linux endpoint (larkspur-linux01)
# Wazuh agent + auditd + INTENTIONALLY weak baseline for controlled signals.
# ---------------------------------------------------------------------------
ENV DEBIAN_FRONTEND=noninteractive
ARG WAZUH_VERSION=4.9.0-1

RUN apt-get update && apt-get install -y \
      curl gnupg2 auditd audispd-plugins sudo openssh-server \
      cron nginx procps iptables ca-certificates lsb-release && \
    rm -rf /var/lib/apt/lists/*

# Install Wazuh agent
RUN curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg && \
    echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
      > /etc/apt/sources.list.d/wazuh.list && \
    apt-get update && apt-get install -y wazuh-agent=${WAZUH_VERSION} && \
    rm -rf /var/lib/apt/lists/*

# --- INTENTIONAL, CONTROLLED WEAKNESSES (documented in the report) ---------
# weak local creds + over-privileged service account for the breach scenario
RUN useradd -m -s /bin/bash svc_pos && echo 'svc_pos:Summer2024!' | chpasswd && \
    echo 'svc_pos ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/90-svc_pos && \
    useradd -m -s /bin/bash compromised && echo 'compromised:password123' | chpasswd && \
    sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config && \
    sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config

COPY auditd.rules /etc/audit/rules.d/larkspur.rules
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh && mkdir -p /var/run/sshd

ENTRYPOINT ["/entrypoint.sh"]
