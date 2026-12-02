## Insider threat: 4.2 (40 users, 21,119 log rows, 0.4 s)

| Method | Flagged | Precision | Recall | F1 |
|---|---|---|---|---|
| CyberTrace v1 (personal baselines + scenario patterns; untuned) | 5 | 1.0 | 1.0 | 1.0 |
| CyberTrace v2 (capped repeats; a flag needs an action; P4) | 5 | 1.0 | 1.0 | 1.0 |
| Baseline (static rules, no personal history) | 6 | 0.667 | 0.8 | 0.727 |

> v2 was written after seeing v1's r4.2 results, so its r4.2 numbers are in-sample. Its fair test is a release it was not designed on (e.g. r5.2).

### CyberTrace v1 (personal baselines + scenario patterns; untuned)

- Precision@5 (top-5 ranked users that are insiders): **1.0**
- Detected insiders with a flagged day inside their incident: 5/5
- False alarms on planted decoys: 0

Ranking (for an investigator reviewing the highest-scoring users first):

| Average precision | Insiders in top 50 | top 100 | top 200 | Median insider rank |
|---|---|---|---|---|
| 1.0 | 1.0 | 1.0 | 1.0 | 3 of 40 |

What the flags rest on (users can have several patterns):

| Pattern | Insiders flagged | Non-insiders flagged |
|---|---|---|
| P1 | 2 | 0 |
| P2 | 2 | 0 |
| P3 | 1 | 0 |

| Indicator present | Insiders flagged | Non-insiders flagged |
|---|---|---|
| new_after_hours | 3 | 0 |
| new_usb | 3 | 0 |
| job_search | 2 | 0 |
| leak_site | 2 | 0 |
| usb_spike | 2 | 0 |
| file_spike | 1 | 0 |
| keylogger | 1 | 0 |
| other_pc | 1 | 0 |

| Scenario | Insiders | Detected (CyberTrace) | Detected (baseline) |
|---|---|---|---|
| 1 | 2 | 2 (1.0) | 2 |
| 2 | 2 | 2 (1.0) | 1 |
| 3 | 1 | 1 (1.0) | 1 |

### CyberTrace v2 (capped repeats; a flag needs an action; P4)

- Precision@5 (top-5 ranked users that are insiders): **1.0**
- Detected insiders with a flagged day inside their incident: 5/5
- False alarms on planted decoys: 0

Ranking (for an investigator reviewing the highest-scoring users first):

| Average precision | Insiders in top 50 | top 100 | top 200 | Median insider rank |
|---|---|---|---|---|
| 1.0 | 1.0 | 1.0 | 1.0 | 3 of 40 |

What the flags rest on (users can have several patterns):

| Pattern | Insiders flagged | Non-insiders flagged |
|---|---|---|
| P1 | 2 | 0 |
| P2 | 2 | 0 |
| P3 | 1 | 0 |

| Indicator present | Insiders flagged | Non-insiders flagged |
|---|---|---|
| new_after_hours | 3 | 0 |
| new_usb | 3 | 0 |
| job_search | 2 | 0 |
| leak_site | 2 | 0 |
| usb_spike | 2 | 0 |
| file_spike | 1 | 0 |
| keylogger | 1 | 0 |
| other_pc | 1 | 0 |

| Scenario | Insiders | Detected (CyberTrace) | Detected (baseline) |
|---|---|---|---|
| 1 | 2 | 2 (1.0) | 2 |
| 2 | 2 | 2 (1.0) | 1 |
| 3 | 1 | 1 (1.0) | 1 |
