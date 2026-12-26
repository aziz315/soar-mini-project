# Scenarios — MITRE ATT&CK mapping & validation

Isolated, authorized lab only. No real blocking; the containment step is simulated.

## Scenario 1 — SSH brute force

- Tactic: Credential Access (TA0006)
- Technique: Brute Force — T1110 (Password Guessing, T1110.001)
- Source: Kali (WSL2), seen by victim as 192.168.153.1
- Detection (Wazuh): rule 5551 (PAM multiple failed logins, level 10),
  rule 5712 (sshd brute force, level 10), rule 5763. Level 10 -> forwarded to W1.
- Workflow: W1 (enrichment OTX + AbuseIPDB -> decision -> TheHive alert)

Validation:
1. From Kali: `for i in $(seq 1 10); do sshpass -p "x$i" ssh -o StrictHostKeyChecking=no fakeuser@192.168.153.131 2>/dev/null; done`
2. Wazuh dashboard: `agent.name:victim AND rule.id:5712` -> level 10 alert.
3. n8n W1: one execution runs to TheHive; a second burst within 10 min is
   stopped at `new?` (idempotency).
4. TheHive: one "Brute force SSH on victim" alert, tag T1110.

Evidence: evidence/scenario1/

## Scenario 2 — SSH key persistence

- Tactic: Persistence (TA0003)
- Technique: Account Manipulation: SSH Authorized Keys — T1098.004
- Action: attacker appends a key to ~/.ssh/authorized_keys on victim
- Detection (Wazuh): built-in rule 550 (integrity checksum changed, level 7),
  raised by custom rule 100100 (level 12, T1098.004) matching `authorized_keys`.
  Level 12 -> forwarded to W2. Custom rule: wazuh/local_rules.xml.
- Workflow: W2 (dedup -> human approval -> containment with retry/timeout -> DLQ -> TheHive)

Validation:
1. On victim: add `~/.ssh` to realtime syscheck (see README), restart agent.
2. On victim: `echo "ssh-ed25519 AAAA...test attacker@evil" >> ~/.ssh/authorized_keys`
3. Wazuh dashboard: `agent.name:victim AND rule.id:100100` -> level 12 alert.
4. n8n W2 pauses at `Analyst approval` (form link via `$execution.resumeFormUrl`).
   - APPROVE -> Containment -> TheHive alert.
   - REJECT -> stops at `approved?`, no action.
   - no answer in 10 min -> timeout, no action.
   - Containment failure (httpbin /status/503) -> DLQ.

Evidence: evidence/scenario2/

## Scenario 3 — TODO (Tracecat / AI-augmented)

- Planned technique: TBD (e.g. T1078 Valid Accounts or T1548.003 Sudo)
- AI triage with human oversight before any impactful action.
