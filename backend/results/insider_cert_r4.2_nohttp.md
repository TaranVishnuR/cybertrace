## Insider threat: 4.2 (1000 users, 4,335,799 log rows, 56.1 s)

> Skipped files: http.csv; indicators that need them could not fire.

| Method | Flagged | Precision | Recall | F1 |
|---|---|---|---|---|
| CyberTrace (personal baselines + scenario patterns) | 141 | 0.383 | 0.771 | 0.512 |
| Baseline (static rules, no personal history) | 140 | 0.307 | 0.614 | 0.41 |

- Precision@70 (top-70 ranked users that are insiders): **0.3**
- Detected insiders with a flagged day inside their incident: 54/54

| Scenario | Insiders | Detected (CyberTrace) | Detected (baseline) |
|---|---|---|---|
| 1 | 30 | 30 (1.0) | 30 |
| 2 | 30 | 14 (0.467) | 5 |
| 3 | 10 | 10 (1.0) | 8 |

Missed insiders: CCL0068, CEJ0109, CQW0652, DIB0285, EDB0714, IJM0776, IKR0401, IUB0565, JJM0203, LCC0819, NWT0098, PNL0301, PSF0133, RAR0725, RMW0542, XHW0498
