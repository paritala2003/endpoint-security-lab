# Architecture & key engineering decisions

**Why container-native instead of local VMs**
- Reproducible (`docker compose up`), version-controlled, runs identically on a
  laptop or a single cloud EC2 host. No hypervisor sprawl.
- Trade-off: containers share the host kernel, so kernel-level Linux telemetry
  (auditd/eBPF) is less isolated than a true VM. We grant only `AUDIT_READ` and
  document this as a realism limitation. For higher fidelity, the same agent
  config runs on a cloud Linux VM endpoint unchanged.

**Why Wazuh as SIEM**
- Open-source, ships agents + decoders + a native active-response framework that
  gives us *allowlisted, auditable, reversible* remediation out of the box —
  ideal for the Part D safety requirements.

**Why the AI is gated, not autonomous**
- The LLM classifies and recommends; it emits a JSON enum only. A YAML allowlist
  + confidence/severity thresholds gate every action, and execution is delegated
  to predefined Wazuh AR commands. This is the SOAR "human-in-the-loop / least
  authority" pattern — the AI can never run arbitrary commands.

**Reliability / maintainability**
- Stateless AI service (read-only FS, append-only audit volume), restart-always
  policies, isolated bridge network, secrets via `.env` (never committed).
