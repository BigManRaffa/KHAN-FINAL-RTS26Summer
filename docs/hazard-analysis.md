# Hazard analysis

| Hazard | Effect | Mitigation in code | Standard |
|--------|--------|--------------------|----------|
| Physical tamper | Attacker opens/probes the device | Tamper ISR latches `integrity_valid=false`; attestation stays revoked until power cycle | IEC 62443 SR 3.4 (integrity) |
| Task starvation / hang | A pipeline stage stalls, cycles stop | Per-task heartbeats (prod/cons/coord/resp) expose a stalled stage | ISO 26262 (freedom from interference) |
| Queue overflow | Poller outruns digest, samples pile up | Non-blocking `xQueueSend` drops newest and logs the seq; poller never blocks | DO-178C (bounded resource use) |
| Untrusted output after tamper | Device keeps vouching for bad data | Digest drops untrusted samples, audit refuses to commit, web page flips UNSAFE | IEC 62443 SR 3.4 |
| Connectivity loss | Wi-Fi drops, monitor unreachable | Auto-reconnect handler; core pipeline runs independent of the network | Graceful degradation |

**Degraded mode:** on tamper the system does not halt. It keeps running but stops trusting, LED holds solid, terminal logs REVOKED, web page shows STATUS: UNSAFE, so the breach is always reported rather than hidden.