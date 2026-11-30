## Ransomware reconstruction (synthetic Windows event logs)

> Synthetic cases written alongside the rules: perfect scores show the designed scenarios are handled, not real-world accuracy.

| Method | TP | FP | TN | FN |
|---|---|---|---|---|
| CyberTrace (attack-chain rules) | 4 | 0 | 2 | 0 |
| Baseline (alarm on any single indicator) | 4 | 1 | 1 | 0 |

- Attack-chain stages: precision 1.0, recall 1.0 (23 of 23)
- Entry point (IP, account, computer) correct: 4/4
- Encryptions found: 5/5; extension and file count exact: 5/5; largest start/end time error: 0.0 s
- Ransom note identified: 4/4

| Case | Kind | Verdict | Baseline | Stages found / expected |
|---|---|---|---|---|
| rw01 | attack | ✔ attack | alarm | 7/7 |
| rw02 | attack | ✔ attack | alarm | 5/5 |
| rw03 | attack | ✔ attack | alarm | 5/5 |
| rw04 | attack | ✔ attack | alarm | 5/5 |
| rw05 | benign | ✔ no alarm | alarm | 1/1 |
| rw06 | benign | ✔ no alarm | none | 0/0 |
