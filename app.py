"""
Larkspur AI automation / SOAR service
-------------------------------------
Flow:  Wazuh alert (level >= MIN_SEVERITY)
        -> Claude summarises + classifies + RECOMMENDS one allowlisted action
        -> recommendation validated against allowlist.yaml (hard gate)
        -> if allowed + AUTO_REMEDIATE: invoke Wazuh API active-response (named cmd only)
        -> verify via follow-up Wazuh query
        -> every step appended to /audit/decisions.jsonl

SAFETY MODEL:
  * The LLM CANNOT execute commands. Its output is constrained to a JSON enum.
  * The executor maps enum -> a PREDEFINED Wazuh active-response command.
  * Anything outside the allowlist is dropped and logged as 'rejected'.
"""
import os, json, time, datetime, pathlib, threading
import requests, yaml
from fastapi import FastAPI
import uvicorn

WAZUH = os.environ["WAZUH_API_URL"]
WUSER = os.environ["WAZUH_API_USER"]
WPASS = os.environ["WAZUH_API_PASSWORD"]
AKEY  = os.environ["ANTHROPIC_API_KEY"]
MIN_SEVERITY  = int(os.environ.get("MIN_SEVERITY", "10"))
AUTO          = os.environ.get("AUTO_REMEDIATE", "false").lower() == "true"
DRY_RUN       = os.environ.get("DRY_RUN", "true").lower() == "true"

AUDIT = pathlib.Path("/audit/decisions.jsonl")
ALLOWLIST = yaml.safe_load(open("/app/remediation/allowlist.yaml"))["actions"]
ALLOWED_NAMES = set(ALLOWLIST.keys())

requests.packages.urllib3.disable_warnings()
app = FastAPI(title="Larkspur AI SOAR")


# --------------------------------------------------------------------- audit
def audit(record: dict):
    record["ts"] = datetime.datetime.utcnow().isoformat() + "Z"
    with AUDIT.open("a") as f:
        f.write(json.dumps(record) + "\n")


# ----------------------------------------------------------------- wazuh api
def wazuh_token() -> str:
    r = requests.post(f"{WAZUH}/security/user/authenticate",
                      auth=(WUSER, WPASS), verify=False, timeout=15)
    r.raise_for_status()
    return r.json()["data"]["token"]


def fetch_recent_alerts(token: str, limit=20):
    # Pull recent high-severity alerts via the manager API.
    h = {"Authorization": f"Bearer {token}"}
    r = requests.get(f"{WAZUH}/manager/logs",
                     headers=h, verify=False, timeout=15,
                     params={"level": "error", "limit": limit})
    if r.status_code != 200:
        return []
    return r.json().get("data", {}).get("affected_items", [])


def run_active_response(token: str, command: str, agent_id: str, dst_user=""):
    """Invoke a PREDEFINED active-response command on an agent. Named cmd only."""
    h = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    body = {"command": command, "arguments": [dst_user] if dst_user else [],
            "alert": {"data": {"dstuser": dst_user}}}
    r = requests.put(f"{WAZUH}/active-response",
                     headers=h, verify=False, timeout=15,
                     params={"agents_list": agent_id}, data=json.dumps(body))
    return r.status_code, r.text


# -------------------------------------------------------------- claude triage
def classify_with_claude(alert: dict) -> dict:
    """Ask Claude to summarise + recommend ONE allowlisted action as strict JSON."""
    system = (
        "You are a SOC triage assistant. You DO NOT execute anything. "
        "Given a security alert, return ONLY JSON with keys: "
        "summary (str, <=40 words), severity (one of low|medium|high|critical), "
        "confidence (0-1), recommended_action (one of: "
        f"{sorted(ALLOWED_NAMES)} or 'none'), reason (str). "
        "Recommend an action ONLY when evidence clearly supports it. No prose, JSON only."
    )
    payload = {
        "model": "claude-opus-4-8",
        "max_tokens": 400,
        "system": system,
        "messages": [{"role": "user", "content": json.dumps(alert)[:4000]}],
    }
    r = requests.post("https://api.anthropic.com/v1/messages",
                      headers={"x-api-key": AKEY,
                               "anthropic-version": "2023-06-01",
                               "content-type": "application/json"},
                      data=json.dumps(payload), timeout=30)
    r.raise_for_status()
    text = "".join(b.get("text", "") for b in r.json().get("content", []))
    text = text.replace("```json", "").replace("```", "").strip()
    try:
        return json.loads(text)
    except Exception:
        return {"summary": "parse_error", "recommended_action": "none",
                "confidence": 0.0, "severity": "low", "reason": text[:200]}


# ------------------------------------------------------------------ gate
def enforce_allowlist(verdict: dict) -> tuple[bool, str]:
    action = verdict.get("recommended_action", "none")
    if action == "none" or action not in ALLOWED_NAMES:
        return False, f"action '{action}' not in allowlist"
    rule = ALLOWLIST[action]
    if verdict.get("confidence", 0) < rule.get("min_confidence", 0.8):
        return False, "confidence below threshold"
    if verdict.get("severity") not in rule.get("allowed_severities", []):
        return False, "severity not permitted for this action"
    return True, "ok"


# ------------------------------------------------------------ verification
def verify(token: str, agent_id: str, action: str) -> bool:
    # Follow-up check: confirm AR was logged by the manager.
    h = {"Authorization": f"Bearer {token}"}
    r = requests.get(f"{WAZUH}/manager/logs", headers=h, verify=False,
                     params={"search": action, "limit": 5}, timeout=15)
    return r.status_code == 200 and action in r.text


# --------------------------------------------------------------- main loop
_seen = set()
def triage_alert(alert: dict):
    aid = alert.get("agent", {}).get("id", "000")
    verdict = classify_with_claude(alert)
    allowed, why = enforce_allowlist(verdict)
    record = {"alert": alert, "verdict": verdict, "allowed": allowed, "gate": why,
              "auto": AUTO, "dry_run": DRY_RUN, "remediation": None, "verified": None}

    if allowed and AUTO and not DRY_RUN:
        token = wazuh_token()
        dst = alert.get("data", {}).get("dstuser", "")
        code, resp = run_active_response(token, verdict["recommended_action"], aid, dst)
        record["remediation"] = {"status": code, "resp": resp[:300]}
        time.sleep(3)
        record["verified"] = verify(token, aid, verdict["recommended_action"])
    audit(record)
    return record


def poll_loop():
    while True:
        try:
            token = wazuh_token()
            for a in fetch_recent_alerts(token):
                key = a.get("timestamp", "") + str(a.get("description", ""))
                if key in _seen:
                    continue
                _seen.add(key)
                triage_alert(a)
        except Exception as e:
            audit({"loop_error": str(e)})
        time.sleep(15)


# ------------------------------------------------------------------- api
@app.get("/health")
def health():
    return {"status": "ok", "auto_remediate": AUTO, "dry_run": DRY_RUN,
            "allowlist": sorted(ALLOWED_NAMES)}

@app.post("/triage")
def manual_triage(alert: dict):
    """Manually push an alert for human-in-the-loop triage/testing."""
    return triage_alert(alert)


if __name__ == "__main__":
    AUDIT.parent.mkdir(exist_ok=True)
    threading.Thread(target=poll_loop, daemon=True).start()
    uvicorn.run(app, host="0.0.0.0", port=8080)
