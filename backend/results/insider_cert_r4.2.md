## Insider threat: 4.2 (1000 users, 32,770,222 log rows, 1357.1 s)

| Method | Flagged | Precision | Recall | F1 |
|---|---|---|---|---|
| CyberTrace (personal baselines + scenario patterns) | 564 | 0.124 | 1.0 | 0.221 |
| Baseline (static rules, no personal history) | 142 | 0.317 | 0.643 | 0.425 |

- Precision@70 (top-70 ranked users that are insiders): **0.371**
- Detected insiders with a flagged day inside their incident: 70/70

Ranking (for an investigator reviewing the highest-scoring users first):

| Average precision | Insiders in top 50 | top 100 | top 200 | Median insider rank |
|---|---|---|---|---|
| 0.271 | 0.243 | 0.443 | 0.757 | 120 of 1000 |

What the flags rest on (users can have several patterns):

| Pattern | Insiders flagged | Non-insiders flagged |
|---|---|---|
| P1 | 28 | 0 |
| P2 | 33 | 16 |
| P3 | 10 | 0 |
| none | 10 | 478 |

| Indicator present | Insiders flagged | Non-insiders flagged |
|---|---|---|
| job_search | 60 | 477 |
| other_pc | 17 | 77 |
| new_after_hours | 29 | 46 |
| file_spike | 15 | 16 |
| usb_spike | 27 | 11 |
| mass_email | 0 | 1 |
| keylogger | 10 | 0 |
| leak_site | 30 | 0 |
| new_usb | 36 | 0 |

| Scenario | Insiders | Detected (CyberTrace) | Detected (baseline) |
|---|---|---|---|
| 1 | 30 | 30 (1.0) | 30 |
| 2 | 30 | 30 (1.0) | 5 |
| 3 | 10 | 10 (1.0) | 10 |
