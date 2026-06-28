# Endpoint Security Lab — Larkspur Retail Group (container-native)

A complete, reproducible lab for **B9CY110** that uses **no local VMs**. The SIEM
and AI automation stack run entirely in **Docker Compose** on one host (your
machine's Docker, or a single cloud EC2 instance). Endpoints are containers
(Linux) and a cloud agent host (Windows).

```
┌──────────────────────── Docker host (one machine / one EC2) ───────────────────────┐
│                                                                                     │
│   ┌─────────────┐   events   ┌──────────────┐   index   ┌────────────────┐          │
│   │ linux-       │ ─────────► │ wazuh-       │ ────────► │ wazuh-indexer  │          │
│   │ endpoint     │  1514/tcp  │ manager      │  9200     │ (OpenSearch)   │          │
│   │ agent+auditd │ ◄───────── │ detections   │ ◄──────── │                │          │
│   └─────────────┘  active-    │ +active-resp │           └───────┬────────┘          │
│         ▲           response  └──────┬───────┘                   │ 5601              │
│         │                            │ 55000 API          ┌──────▼────────┐          │
│   ┌─────┴───────┐    PUT /active-    │                    │ wazuh-        │          │
│   │ ai-          │ ◄── response ─────┤                    │ dashboard(UI) │          │
│   │ automation   │   (named cmd      │                    └───────────────┘          │
│   │ Claude triage│    only, gated)   │                                               │
│   └─────────────┘                    │                                               │
└──────────────────────────────────────┼───────────────────────────────────────────--┘
                                        │ 1514/1515 (VPC-only)
                                ┌───────▼────────┐
                                │ larkspur-win01 │  cloud Windows host
                                │ agent+Sysmon+  │  (AWS EC2 / Azure)
                                │ PowerShell log │
                                └────────────────┘
```

## Prerequisites
- Docker + Docker Compose v2, ≥ 6 GB RAM free
- An Anthropic API key for the AI triage component
- (For Windows endpoint) one cloud Windows instance — see `endpoints/windows/README.md`

## Quick start (runbook)
```bash
# 1. Configure secrets
cp .env.example .env && nano .env           # set passwords + ANTHROPIC_API_KEY

# 2. Generate Wazuh certificates (one-off)
bash generate-certs.sh

# 3. Bring up the SIEM + Linux endpoint + AI automation
docker compose up -d --build

# 4. Open the SIEM:  https://localhost   (admin / $INDEXER_PASSWORD)
#    Confirm Agents > Active shows larkspur-linux01

# 5. (Optional) add the Windows endpoint — endpoints/windows/README.md

# 6. Run the breach simulation
docker compose exec linux-endpoint bash /attack-sim/linux_attacks.sh
#    (Windows) run attack-sim/windows_attacks.ps1 on larkspur-win01

# 7. Watch detections 100100–100150 fire in the dashboard, and the AI
#    automation audit trail:
docker compose exec ai-automation cat /audit/decisions.jsonl

# 8. Check remediation + rollback (active-response log on the manager)
docker compose exec wazuh-manager cat /var/ossec/logs/active-responses.log
```

## How remediation stays safe (Part D requirements)
- The **LLM never executes commands.** It returns JSON with one action from a
  fixed enum. `ai-automation/remediation/allowlist.yaml` is the hard gate.
- Remediation runs only through Wazuh **active-response** = predefined, named
  commands logged to `active-responses.log` → **auditable**.
- Actions are **reversible**: `disable-account` and `isolate-host` auto-rollback
  on the AR `<timeout>`; the AR scripts also implement an explicit `delete`
  (rollback) path.
- `AUTO_REMEDIATE=false` gives full **human-in-the-loop**; `DRY_RUN=true`
  classifies without acting.

## Containers are hardened
- `ai-automation`: non-root user, `read_only` root FS, `tmpfs` for /tmp, no caps
- `linux-endpoint`: not privileged; only `AUDIT_READ` capability
- Isolated bridge network; only the SIEM UI/API are published to the host

## Repo layout
```
docker-compose.yml          full stack
.env.example                secrets template
generate-certs.sh           Wazuh cert bootstrap
wazuh/config/rules/         6 custom detections (local_rules.xml)
wazuh/config/manager/       ossec.conf + active-response scripts (+rollback)
endpoints/linux/            vulnerable Linux endpoint image + auditd rules
endpoints/windows/          cloud Windows agent setup + Sysmon/PS logging
attack-sim/                 benign, repeatable attacker-signal scripts
ai-automation/              Claude triage service + allowlist + Dockerfile
docs/                       architecture + detection→ATT&CK mapping
```

## ⚠️ Academic integrity & AI disclosure
This repo is a **technical starting point**. To meet the assessment you must:
deploy it yourself, generate your own evidence/screenshots, write the report's
threat model / literature review / discussion in **your own words**, and record
your own video. The brief **requires you to disclose generative-AI use** — state
in your video that AI assisted with scaffolding the configs, and that the AI
triage component uses the Claude API. The build, evidence and analysis must be
individual work.
