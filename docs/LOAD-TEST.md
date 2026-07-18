# Load Test — method, hardware, raw numbers, caveats

_Populated in M5 (CLAUDE.md §9). Will record: topology (server container CPU/memory
limits from docker-compose.yml, harness host), hardware, k6 scenarios
(baseline_50 / ramp_to_break / limiter_under_load), and the honest error breakdown
(2xx / validation-4xx / 429 / 5xx / timeout as separate series)._
