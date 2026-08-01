# RoT-0 FINAL — Real-Time Systems Final Capstone

A root-of-trust attestation system that latches into a revoked state on tamper, built to demonstrate real-time integrity monitoring and graceful degradation for a hardware-security role.

- **Video:** <[YouTube](https://www.youtube.com/watch?v=-ykAg7UgMBo)>
- **Live Wokwi:** [KHAN-FINAL-RTS26Summer](https://github.com/BigManRaffa/KHAN-FINAL-RTS26Summer)

## Architecture

![RoT-0 system architecture](docs/system-diagram.jpg)

Data flows one way through Core 1: producer samples the tamper line into a depth-8 queue, digest measures each sample, an event group releases the coordinator once both bits are set, and a task notification wakes the audit responder to commit the cycle. The tamper ISR (GPIO 18) latches the `integrity_valid` flag every task reads. Core 0 stays off the real-time path, only observing shared state for the monitor.

## Tasks & timing (WCET evidence)

| Task | Period T | WCET C | U=C/T | Priority | Deadline |
|------|---------:|-------:|------:|---------:|---------:|
| producer (tamper poll) | 50 | 0.039 | 0.001 | 8 | 50 |
| consumer (digest) | 50 | 19.322 | 0.386 | 8 | 50 |
| blink (beacon) | 1000 | 22.001 | 0.022 | 5 | 1000 |

U = 0.409 < RM bound (0.780) → schedulable under RM and EDF. Times in ms; consumer/blink are inflated by the blocking `ESP_LOGI` on Wokwi's simulated UART, still well under bound.

## Hazard analysis & standard mapping

| Hazard | Mitigation in code | Standard |
|--------|--------------------|----------|
| Physical tamper | ISR latches `integrity_valid=false`, revoked until power cycle | IEC 62443 SR 3.4 |
| Task starvation / hang | Per-task heartbeats expose a stalled stage | ISO 26262 |
| Queue overflow | Non-blocking `xQueueSend` drops newest, poller never blocks | DO-178C |
| Untrusted output after tamper | Digest drops samples, audit refuses to commit, page flips UNSAFE | IEC 62443 SR 3.4 |
| Connectivity loss | Auto-reconnect; pipeline runs independent of network | Graceful degradation |

## Graceful degradation

On tamper the system does not halt, it keeps running but stops trusting: digest marks samples untrusted, audit refuses to commit, the LED holds solid, and the web page flips to `STATUS: UNSAFE`. Detected the instant the line asserts, reported across LED, serial, and web at once, and held until power cycle.

## Build & run

To run this program, you need have a Wokwi account, the wokwi private gateway to either run it in the website, or run it in the vscode extention. Select the ESP32-S3 as the board, and the ESP-IDF as a template under the advanced templates section. Make 2 files,`main.c` and `diagram.json`, and then run. `USE_WEBSERVER 1` for the web monitor, `0` for serial. Press the tamper button to trigger the latched revocation.

## Tailored for

Hardware-security / embedded-security engineering: the latched non-recoverable tamper response mirrors real root-of-trust hardware, the fail-secure degradation (keep running, stop trusting, always report) reflects how secure elements log an attack instead of halting, and the dual-core split isolates the attestation pipeline from the network-facing monitor.