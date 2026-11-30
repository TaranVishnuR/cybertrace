## Insider threat: 4.2 (1000 users, 32,770,222 log rows, 1134.0 s)

| Method | Flagged | Precision | Recall | F1 |
|---|---|---|---|---|
| CyberTrace (personal baselines + scenario patterns) | 564 | 0.124 | 1.0 | 0.221 |
| Baseline (static rules, no personal history) | 142 | 0.317 | 0.643 | 0.425 |

- Precision@70 (top-70 ranked users that are insiders): **0.371**
- Detected insiders with a flagged day inside their incident: 70/70

| Scenario | Insiders | Detected (CyberTrace) | Detected (baseline) |
|---|---|---|---|
| 1 | 30 | 30 (1.0) | 30 |
| 2 | 30 | 30 (1.0) | 5 |
| 3 | 10 | 10 (1.0) | 10 |
