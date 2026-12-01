## Insider threat: 4.2 (1000 users, 32,770,222 log rows, 1578.6 s)

| Method | Flagged | Precision | Recall | F1 |
|---|---|---|---|---|
| CyberTrace v1 (personal baselines + scenario patterns; untuned) | 564 | 0.124 | 1.0 | 0.221 |
| CyberTrace v2 (capped repeats; a flag needs an action; P4) | 216 | 0.306 | 0.943 | 0.462 |
| Baseline (static rules, no personal history) | 142 | 0.317 | 0.643 | 0.425 |

> v2 was written after seeing v1's r4.2 results, so its r4.2 numbers are in-sample. Its fair test is a release it was not designed on (e.g. r5.2).

### CyberTrace v1 (personal baselines + scenario patterns; untuned)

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

### CyberTrace v2 (capped repeats; a flag needs an action; P4)

- Precision@70 (top-70 ranked users that are insiders): **0.486**
- Detected insiders with a flagged day inside their incident: 66/66

Ranking (for an investigator reviewing the highest-scoring users first):

| Average precision | Insiders in top 50 | top 100 | top 200 | Median insider rank |
|---|---|---|---|---|
| 0.464 | 0.357 | 0.671 | 0.857 | 77 of 1000 |

What the flags rest on (users can have several patterns):

| Pattern | Insiders flagged | Non-insiders flagged |
|---|---|---|
| P1 | 28 | 0 |
| P2 | 33 | 16 |
| P3 | 10 | 0 |
| P4 | 6 | 17 |
| none | 5 | 120 |

| Indicator present | Insiders flagged | Non-insiders flagged |
|---|---|---|
| ext_email_attach | 23 | 138 |
| job_search | 56 | 111 |
| other_pc | 17 | 29 |
| file_spike | 15 | 18 |
| new_after_hours | 29 | 15 |
| usb_spike | 23 | 8 |
| keylogger | 10 | 0 |
| leak_site | 30 | 0 |
| new_usb | 36 | 0 |

| Scenario | Insiders | Detected (CyberTrace) | Detected (baseline) |
|---|---|---|---|
| 1 | 30 | 30 (1.0) | 30 |
| 2 | 30 | 26 (0.867) | 5 |
| 3 | 10 | 10 (1.0) | 10 |

Missed insiders: CCL0068, DRR0162, NWT0098, RMW0542
