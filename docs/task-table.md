# Task table & WCET evidence

RoT-0 FINAL runs its real-time workload on Core 1. Each period T is set in the code and each WCET C is the worst-case execution time measured on-device with `esp_timer_get_time()` around the task body (the `[wcet]` line printed once a second by the serial monitor). Deadline is taken equal to the period.

| Task | Period T | WCET C | U=C/T | Priority | Deadline |
|------|---------:|-------:|------:|---------:|---------:|
| producer (tamper poll) | 50 | 0.039 | 0.001 | 8 | 50 |
| consumer (digest) | 50 | 19.322 | 0.386 | 8 | 50 |
| blink (beacon) | 1000 | 22.001 | 0.022 | 5 | 1000 |

Total utilization U = 0.409  (RM bound for n=3 = 0.780; U < bound, so the set is schedulable under Rate-Monotonic and feasible under EDF, independent periodic tasks, deadline = period.)

## Notes on the measurements

All values are in milliseconds. T is the loop period from the code (producer and consumer run on the 50 ms sample cadence, blink pulses at 1 Hz). C is the max seen over a 10 s run. The consumer and blink figures are inflated by the blocking `ESP_LOGI` write on Wokwi's simulated UART rather than real compute, but the set stays well under the RM bound either way.
