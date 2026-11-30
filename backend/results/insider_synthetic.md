## Insider threat: 4.2 (40 users, 21,119 log rows, 0.2 s)

| Method | Flagged | Precision | Recall | F1 |
|---|---|---|---|---|
| CyberTrace (personal baselines + scenario patterns) | 5 | 1.0 | 1.0 | 1.0 |
| Baseline (static rules, no personal history) | 6 | 0.667 | 0.8 | 0.727 |

- Precision@5 (top-5 ranked users that are insiders): **1.0**
- Detected insiders with a flagged day inside their incident: 5/5
- False alarms on planted decoys: 0

| Scenario | Insiders | Detected (CyberTrace) | Detected (baseline) |
|---|---|---|---|
| 1 | 2 | 2 (1.0) | 2 |
| 2 | 2 | 2 (1.0) | 1 |
| 3 | 1 | 1 (1.0) | 1 |
