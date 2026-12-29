# SOAR Mini-Project — Architecture

## Lab environment

| Component | Role | Address |
|-----------|------|---------|
| `victim` VM (Ubuntu 24.04) | Monitored endpoint, Wazuh agent `001` | 192.168.153.131 |
| Kali (WSL2) | Attacker | appears as 192.168.153.1 (NAT) |
| `soar` VM (Ubuntu 24.04, Docker) | Wazuh 4.13.1 single-node SIEM + n8n/webdis/httpbin + TheHive | 192.168.153.130 |
| Windows host + Docker Desktop (WSL2, 13 GB) | Tracecat 1.3.1 stack + ollama `qwen3:1.7b` (AI-augmented SOAR) | localhost:8510 |

> Detection runs on the live Wazuh SIEM in the `soar` VM. The AI-augmented
> response (Tracecat, W3) runs in Docker Desktop and replays the genuine
> captured alert, because the full Tracecat stack needs ~13 GB and cannot
> co-reside with the Wazuh VM on a 16 GB laptop. Detection and response are
> therefore two reproducible stages.

## End-to-end flow

```mermaid
flowchart TD
    subgraph DET["1 - Detection (live Wazuh SIEM)"]
        A[Kali attacker] -->|SSH brute force / authorized_keys / sudo| V[victim host - Wazuh agent 001]
        V --> WM[Wazuh manager 4.13.1<br/>rules + MITRE mapping]
    end

    WM -->|rule 5712/5551 - T1110| W1
    WM -->|rule 100100 - T1098.004| W2
    WM -->|rule 5401 - T1548.003<br/>alert captured to JSON| REPLAY

    subgraph CONV["2 - Conventional SOAR (n8n)"]
        W1["W1 - Brute Force SSH<br/>extract - dedup - OTX || AbuseIPDB - decide - TheHive alert"]
        W2["W2 - SSH Persistence<br/>extract - dedup - analyst approval - containment - DLQ"]
    end

    REPLAY[["scenario3-alert.json<br/>(replayed into Tracecat webhook)"]]

    subgraph AI["3 - AI-augmented SOAR (Tracecat + local LLM)"]
        REPLAY --> EX[extract<br/>deterministic MITRE from alert]
        EX --> TR[triage<br/>ollama qwen3:1.7b - structured JSON]
        TR --> PA[parse verdict]
        PA --> CC[create_case<br/>AI opinion + ground truth + proposed containment]
    end

    CC --> HUMAN{{Analyst reviews case}}
    HUMAN -->|approve = run W3-Contain| BLOCK[tools.wazuh.block_ip<br/>firewall-drop active response]
    HUMAN -->|deny| NOOP[No action - decision logged]
    BLOCK --> AG[Wazuh agents 001/002<br/>rule 651 - host blocked]

    W1 --> TH[(TheHive / Tracecat cases)]
    W2 --> TH
    CC --> TH
```

## Design principle (W3)

The AI step **analyses** and **proposes**; it never acts. Two independent
safeguards sit between the model and any host change:

1. **The MITRE ID is taken from the Wazuh alert, not the model** (`extract`
   reads `rule.mitre.id`), eliminating the hallucinated-identifier failure
   mode observed in Lab 6.
2. **Containment is an explicit, human-triggered action.** `qwen3:1.7b`
   labelled this real privilege-escalation attempt as `false_positive` while
   its own summary called it a "potential sudo privilege-escalation attempt" —
   a small model cannot be trusted to gate a block. So the block
   (`tools.wazuh.block_ip`) lives in a separate `W3-Contain` workflow that an
   analyst runs by hand after reviewing the AI-triaged case. Human oversight
   precedes the significant action by construction.
