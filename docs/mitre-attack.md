# MITRE ATT&CK Mapping

Each attack scenario is tied to a distinct workflow and a distinct ATT&CK
technique. Technique names and IDs are taken from the Wazuh alert
(`rule.mitre`), not inferred.

| # | Scenario | Workflow | Tactic(s) | Technique (ID) | Wazuh rule(s) | Real trace |
|---|----------|----------|-----------|----------------|---------------|------------|
| 1 | SSH brute force | W1 (n8n) | Credential Access (TA0006) | Brute Force (**T1110**) | 5712, 5551, 5763 | 10 failed SSH logins from Kali; W1 enrichment + TheHive alert |
| 2 | SSH persistence via `authorized_keys` | W2 (n8n) | Persistence (TA0003) | Account Manipulation: SSH Authorized Keys (**T1098.004**) | 100100 (custom, level 12) | FIM detects `authorized_keys` change; W2 approval + containment + DLQ |
| 3 | Sudo privilege escalation | W3 (Tracecat) + W3-Contain | Privilege Escalation (TA0004), Defense Evasion (TA0005) | Abuse Elevation Control Mechanism: Sudo and Sudo Caching (**T1548.003**) | 5401 | Failed `sudo` attempt on victim; W3 AI triage + case + human-approved `block_ip` |

## Technique detail

### T1110 — Brute Force (Credential Access)
Repeated SSH authentication attempts against the target. Wazuh correlates the
repeated `sshd` failures (5712/5551) and the eventual success (5763) from one
source. W1 enriches the source IP (OTX + AbuseIPDB) before raising a TheHive
alert.

### T1098.004 — SSH Authorized Keys (Persistence)
An attacker appends a key to `~/.ssh/authorized_keys` to regain access without
a password. A custom Wazuh FIM rule (100100, level 12) fires on real-time
modification of `authorized_keys`. W2 routes it to an analyst-approval workflow
with timeout, bounded retry, and a dead-letter queue.

### T1548.003 — Sudo and Sudo Caching (Privilege Escalation / Defense Evasion)
Abuse of `sudo` to execute commands as root. Wazuh rule 5401 fires on a failed
sudo attempt (`victim : 1 incorrect password attempt ; USER=root ;
COMMAND=/usr/bin/id`). W3 performs AI triage and opens a case; containment
(network isolation of the host via Wazuh active response) is executed only on
explicit analyst approval through the W3-Contain workflow.
