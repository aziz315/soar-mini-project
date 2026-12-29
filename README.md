# SOAR Mini-Project — Wazuh · n8n · TheHive (Tracecat/AI: in progress)

Integrated SOAR lab covering detection, alert collection, enrichment, orchestration,
response and incident management, in an isolated VMware environment.
Course: SOAR 2026–2027 (Dr. Salah Gontara).

## Architecture

Isolated VMware NAT network (192.168.153.0/24):

- `soar` (192.168.153.130) — Docker host: SIEM + SOAR stack.
- `victim` (192.168.153.131) — Ubuntu 24.04 endpoint with the Wazuh agent.
- `kali` (WSL2) — attacker.

Data flow:

    victim (Wazuh agent)
      -> Wazuh manager (SIEM)
      -> integration (shuffle JSON webhook, rule-filtered)
      -> n8n workflow (orchestration + enrichment + decision)
      -> TheHive (incident)

Full diagram: see `docs/` (TODO).

## Components

| Component | Role | Version |
|---|---|---|
| Wazuh manager/indexer/dashboard | SIEM | 4.13.1 (single-node) |
| Wazuh agent | EDR/endpoint | 4.13.1 |
| n8n | conventional SOAR (W1, W2) | latest |
| Webdis + Redis | idempotency store | 0.1.25 |
| go-httpbin | simulated response endpoint | 2.25.0 |
| TheHive | incident management | 5.8.1 |
| Elasticsearch | TheHive index | 8.19.23 |
| Tracecat + local LLM | AI-augmented SOAR (W3) | TODO |

## Enrichment

OTX + AbuseIPDB, queried directly from n8n. The subject allows "Cortex Analyzers
or an equivalent mechanism"; querying the same TI sources from n8n is that
equivalent mechanism, chosen to fit the lab RAM budget.

Lab note: attacks come from the WSL2 NAT address (a private IP, no public
reputation). For a meaningful enrichment demo, a private source IP is replaced
with a documented public test IP (23.240.77.233, flagged in OTX) inside the
`Extract` node. This substitution is lab-only and flagged in the alert.

## Workflows (conventional SOAR)

W1 — SSH brute force:
`Webhook -> Extract -> Dedup -> new? -> [OTX || AbuseIPDB] -> Merge -> malicious? -> TheHive`

W2 — SSH key persistence:
`Webhook -> Extract -> Dedup -> new? -> Approval link -> Analyst approval (form, 10-min timeout) -> approved? -> Containment (retry+timeout) -> TheHive`, containment error -> DLQ.

### Patterns (for BPMN)

| Pattern | Where |
|---|---|
| Sequence | both |
| Exclusive choice | new?, malicious?, approved? |
| Parallel split | W1: Extract -> OTX & AbuseIPDB |
| Synchronization | W1: Merge |
| Idempotency | Webdis SET NX (both) |
| Human approval | W2: Analyst approval |
| Timeout | W2: 10-min wait limit |
| Bounded retry | W2: Containment |
| Dead-letter queue | W2: DLQ |

## Scenarios

See `docs/scenarios.md` (MITRE mapping + validation).

1. SSH brute force — T1110 (Credential Access) — W1 — done.
2. SSH key persistence — T1098.004 (Persistence) — W2 — done.
3. TODO — W3 (Tracecat/AI).

## Deployment

1. Wazuh (host-level): clone `wazuh/wazuh-docker -b v4.13.1`, generate certs,
   then apply this repo's overlay: mount `wazuh/local_rules.xml` at
   `/var/ossec/etc/rules/local_rules.xml`, and paste the blocks from
   `wazuh/ossec-integrations.xml` into `wazuh_manager.conf`. `docker compose up -d`.
   Change the default Wazuh passwords.
2. SOAR stack: `cd docker/soar-stack && docker compose up -d`. In n8n, import the
   workflows and recreate the OTX / AbuseIPDB / TheHive Header-Auth credentials.
3. TheHive: `cd docker/thehive && cp .env.example .env` (set THEHIVE_SECRET via
   `openssl rand -hex 32`), `docker compose up -d`. Create org SOC + n8n service account.
4. Agent on victim: install wazuh-agent 4.13.1; add `~/.ssh` to realtime syscheck.

## Secrets

No secrets committed. `.env` is gitignored; `docker/thehive/.env.example` is a
template. Wazuh's own compose ships default passwords — change them. API keys
live only in n8n credentials, which are not part of the workflow exports.

## Layout

    docker/soar-stack/   n8n + webdis + httpbin
    docker/thehive/      TheHive + Elasticsearch + .env.example
    wazuh/               custom rule + integration overlay
    workflows/           n8n exports (W1, W2)
    docs/                scenarios, MITRE, BPMN, architecture
    evidence/            execution traces

## Status

- [x] SIEM + agent + detection
- [x] Enrichment (OTX + AbuseIPDB)
- [x] W1, W2, TheHive incidents
- [x] W3 (Tracecat + AI), scenario 3
- [x] Architecture diagram, 3 BPMN
- [x] Final MITRE table + traces

## AI-Augmented SOAR — W3 (Tracecat)

Scenario 3 (**sudo privilege escalation, MITRE T1548.003**, Wazuh rule 5401) is
handled by an AI-augmented workflow in **Tracecat 1.3.1** with a **local LLM**
(`ollama qwen3:1.7b`). Nothing leaves the machine and no API key is required.

### Workflows

- **`W3 - Sudo Privilege Escalation`** (`workflows/W3-sudo-privesc.yaml`)
  `webhook → extract → triage (LLM) → parse → create_case`.
  The MITRE ID is read from the Wazuh alert, not the model. Triage calls ollama
  directly (`core.http_request` → `/api/chat` with a `format` JSON schema) and
  returns `{verdict, recommended_action, summary}`.
- **`W3-Contain`** (`workflows/W3-contain.yaml`)
  A single `tools.wazuh.block_ip` node, **run manually by the analyst** after
  reviewing the case. Pushes a `firewall-drop` active response to the Wazuh
  agents.

### Human oversight before a significant action

Containment is never triggered by the model. The analyst reviews the W3 case
(which shows the AI verdict/summary beside the alert ground truth and a proposed
containment), then approves by running `W3-Contain`, or denies by not running
it. This is deliberate: on this real attack `qwen3:1.7b` returned
`verdict: false_positive` while its own summary called it a "potential sudo
privilege-escalation attempt" — a small local model cannot be trusted to gate a
host-level block.

### Reproduce

1. Start the stack: `cd tp6-lab && docker compose up -d`; ensure `qwen3:1.7b` is
   pulled and set as the org default model; create the `wazuh_wui` credential.
2. Import the two workflow YAMLs; enable the W3 webhook; publish.
3. Replay the captured alert:
   ```
   curl -X POST "<W3_WEBHOOK_URL>" -H "Content-Type: application/json" \
     --data-binary "@scenario3-alert.json"
   ```
4. Review the created case, then run `W3-Contain` to execute containment.

See `docs/architecture.md`, `docs/W3-tracecat.md`, `docs/mitre-attack.md`,
`docs/validation-procedures.md`, and `docs/bpmn/`.

> **Note on secrets.** The repo ships no `.env` and no credentials. The Wazuh
> API user/password and the Tracecat secrets are created locally at setup time.
