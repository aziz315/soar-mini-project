# Validation Procedures

Reproducible steps to re-run and validate each scenario. All commands assume the
stacks are up.

## Prerequisites

- `soar` VM: Wazuh 4.13.1 single-node + n8n/webdis/httpbin + TheHive running
  (`docker compose up -d` in each stack dir; never `-v`).
- Tracecat (Windows Docker Desktop): `cd ~/tp6-lab && docker compose up -d`,
  ollama has `qwen3:1.7b`, org default model set, `wazuh_wui` credential present.

## Scenario 1 — Brute force (W1, T1110)

1. From Kali: attempt ~10 SSH logins with a wrong password against `victim`.
2. Confirm Wazuh raises 5712/5551 (and 5763 on success).
3. Wazuh `shuffle` integration posts to the W1 webhook.
4. Expected: W1 dedups, enriches (OTX + AbuseIPDB in parallel), decides, and
   creates a TheHive alert. Verify the alert exists and the enrichment fields
   are populated.

## Scenario 2 — SSH persistence (W2, T1098.004)

1. On `victim`, append a key to `~/.ssh/authorized_keys` (FIM realtime).
2. Confirm custom rule 100100 (level 12) fires.
3. W2 webhook receives it; an approval link appears (10-min timeout).
4. Validate three paths:
   - **Approve** → containment runs (httpbin `/status/200`).
   - **Deny** → no containment.
   - **Containment failure** (toggle httpbin to `/status/503`) → dead-letter
     queue entry.

## Scenario 3 — Sudo privilege escalation (W3 + W3-Contain, T1548.003)

Detection (live Wazuh, already captured):

1. On `victim`: `sudo /usr/bin/id` and enter a wrong password once.
2. Wazuh rule 5401 fires; the alert was captured to `scenario3-alert.json`.

Response (Tracecat):

3. Replay the alert into the W3 webhook:
   ```powershell
   curl.exe -X POST "http://localhost:8510/api/webhooks/<WF_ID>/<SECRET>" `
     -H "Content-Type: application/json" `
     --data-binary "@$HOME\tp6-lab\scenario3-alert.json"
   ```
4. Expected W3: `Trigger → Extract → Triage → Parse → Create Case` all green;
   a case is created with the AI verdict/summary and the alert ground truth.
5. **Human oversight**: review the case. To approve containment, run the
   `W3-Contain` workflow (manual **Run**).
6. Expected W3-Contain: `block_ip` returns `error: 0`,
   `message: "AR command was sent to all agents"`, `affected_items: ["001","002"]`.
7. (Optional) In the Wazuh dashboard, confirm a **rule 651** host-blocked
   active-response log.

## Reset / safe pause

- `docker compose stop` to pause (keeps volumes). Never `docker compose down -v`.
- After suspend/resume, Docker NAT may break — `docker compose down && up -d`
  (no `-v`) in the Wazuh dir, and restart VMware NAT/DHCP services on Windows.
