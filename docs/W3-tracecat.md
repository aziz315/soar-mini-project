# W3 — AI-Augmented SOAR (Tracecat)

Scenario 3: **sudo privilege escalation (MITRE T1548.003)**, detected by Wazuh
rule 5401. W3 is the AI-augmented workflow required by the brief: it performs an
AI-based analysis step and places human oversight before any significant action.

## Stack

- Tracecat 1.3.1 (Docker Desktop / WSL2 on the Windows host)
- Local LLM: **ollama `qwen3:1.7b`** connected as the organisation's default
  model (base URL `http://ollama:11434/v1`). No alert leaves the machine; no
  cloud key; no secret in the repo.

## Workflow 1 — `W3 - Sudo Privilege Escalation`

Trigger: webhook. The genuine Wazuh alert (`scenario3-alert.json`) is replayed
into it with `curl`.

| Node | Action | Purpose |
|------|--------|---------|
| `extract` | `core.transform.reshape` | Pull the useful fields; **MITRE ID read from `TRIGGER.rule.mitre.id[0]`** (never from the model). |
| `triage` | `core.http_request` → ollama `/api/chat` | AI analysis. `qwen3:1.7b`, `think:false`, `format` JSON schema forcing `{verdict, recommended_action, summary}`. |
| `parse` | `core.transform.reshape` | `FN.deserialize_json(...)` on the model's `message.content`. |
| `create_case` | `core.cases.create_case` | Case with the AI opinion **and** the alert ground truth side by side, plus a "PROPOSED CONTAINMENT (pending analyst approval)" block. |

### Why `core.http_request` and not `ai.action` / `ai.agent`

In this rebuild, the Tracecat agent framework (`ai.action` and `ai.agent`)
rejected the local model with *"Agent configuration is invalid"* / *"agent
action inputs are invalid"* — `qwen3:1.7b` is not registered as a valid
**agent-model** in this instance. The direct `core.http_request` to ollama's
`/api/chat` with a `format` schema is the robust, deterministic equivalent
(the same method used for triage in Lab 6) and is fully reproducible.

## Workflow 2 — `W3-Contain` (human-triggered containment)

A separate, **manually-run** workflow with a single node:

| Node | Action | Inputs |
|------|--------|--------|
| `block_ip` | `tools.wazuh.block_ip` | `ip_address: 192.168.153.131`, `agents_list: ["001","002"]`, `base_url: https://wazuh.manager:55000`, `verify_ssl: false` |

Authentication uses the `wazuh_wui` credential (`WAZUH_WUI_USERNAME`,
`WAZUH_WUI_PASSWORD`). Running it pushes a `firewall-drop` active response to
the agents.

## Human oversight before the significant action

The analyst reviews the W3 case (AI verdict + summary + the ground-truth alert),
then **decides**:

- **Approve** → run `W3-Contain` → real `block_ip` executes.
- **Deny** → do not run it; the decision is logged in the case.

The model never triggers the block. This is a deliberate, defensible design:
`qwen3:1.7b` returned **`verdict: false_positive`** on this genuine attack while
its own summary flagged a "potential sudo privilege-escalation attempt" — a
small local model must not gate a host-level containment action. A human does.

## Validation traces

- **W3 run** — `Trigger → Extract → Triage → Parse → Create Case` all green;
  triage ~24 s (cold model load), case created with AI + ground-truth fields.
- **Model output** — `{"verdict":"false_positive","recommended_action":"monitor","summary":"The alert indicates a potential sudo privilege-escalation attempt. Further analysis is required..."}`
- **W3-Contain run** — `block_ip` returned
  `{"affected_items":["001","002"],"failed_items":[],"total_affected_items":2,"total_failed_items":0,"error":0,"message":"AR command was sent to all agents"}`.

Screenshots in `evidence/scenario3/`.
