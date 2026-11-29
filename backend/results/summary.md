# CyberTrace evaluation results

13 synthetic cases (11 fraud, 2 benign), 52 evidence files, 303 events.

> All cases are synthetic and were written by the same team that built the detectors, so perfect scores show the system handles the designed scenarios; they are not real-world accuracy. The OCR robustness study is the exception: it measures Tesseract on degraded images.

## Overall (micro-averaged over all cases)

| Measure | Result |
|---|---|
| Cross-file links: precision / recall / F1 | 1.0 / 0.983 / 0.992 (118 of 120) |
| Links found **without** identifier normalisation (recall) | 0.783 |
| Key entity recall: text files / screenshots (OCR) | 1.0 / 0.95 |
| Timeline order, mean Kendall τ (Phase 3) / naive baseline | 1.0 / 0.722 |
| Date-only debits whose inferred window contains the true time | 15/15 (median width 6 min, widest 288 min) |
| Planted conflicts: precision / recall | 1.0 / 1.0 (6 of 6) |
| Planted gaps: precision / recall | 1.0 / 1.0 (3 of 3) |
| Fraud playbook, case level: TP / FP / TN / FN | 10 / 0 / 2 / 0 |
| Payee UPI IDs for freeze requests: precision / recall | 1.0 / 1.0 |
| Total loss computed exactly | 10/10 |
| Traceability (cited offsets re-open exactly) | 373/373 |

## Per case

| Case | Files | Links P/R | Links R (no norm.) | τ / naive | Windows | Conflicts | Gaps | Playbook |
|---|---|---|---|---|---|---|---|---|
| synthetic-case01 | 5 | 1.0/1.0 | 1.0 | 1.0 / 0.606 | 2/2 | 0/0 | 0/0 | — |
| s01 | 4 | 1.0/1.0 | 0.667 | 1.0 / 0.778 | 1/1 | 0/0 | 0/0 | ✔ match |
| s02 | 3 | 1.0/1.0 | 0.875 | 1.0 / 1.0 | 0/0 | 0/0 | 1/1 | ✔ match |
| s03 | 5 | 1.0/0.867 | 0.667 | 1.0 / 0.692 | 2/2 | 1/1 | 0/0 | ✔ match |
| s04 | 4 | 1.0/1.0 | 0.667 | 1.0 / 0.722 | 1/1 | 1/1 | 0/0 | ✔ match |
| s05 | 4 | 1.0/1.0 | 0.75 | 1.0 / 0.564 | 2/2 | 1/1 | 0/0 | ✔ match |
| s06 | 3 | 1.0/1.0 | 0.75 | 1.0 / 0.6 | 1/1 | 0/0 | 0/0 | ✔ match |
| s07 | 5 | 1.0/1.0 | 0.833 | 1.0 / 0.867 | 1/1 | 0/0 | 0/0 | ✔ match |
| s08 | 3 | 1.0/1.0 | 1.0 | 1.0 / 1.0 | 0/0 | 0/0 | 0/0 | ✔ no match |
| s09 | 3 | 1.0/1.0 | 1.0 | 1.0 / 1.0 | 0/0 | 0/0 | 0/0 | ✔ no match |
| s10 | 5 | 1.0/1.0 | 0.786 | 1.0 / 0.818 | 2/2 | 2/2 | 2/2 | ✔ match |
| s11 | 3 | 1.0/1.0 | 0.667 | 1.0 / 0.6 | 1/1 | 0/0 | 0/0 | ✔ match |
| s12 | 5 | 1.0/1.0 | 0.786 | 1.0 / 0.692 | 2/2 | 1/1 | 0/0 | ✔ match |

## OCR robustness (tesseract 5.4.0.20240606, 5 screenshots)

| Condition | Enlarge small images | Entity recall | Entity precision | Bubbles counted exactly | Message times recovered | Mean OCR confidence |
|---|---|---|---|---|---|---|
| original | no | 0.947 | 0.947 | 5/5 | 1.0 | 94.5 |
| original | yes | 0.947 | 0.947 | 5/5 | 1.0 | 94.5 |
| downscale 60% | no | 0.895 | 0.895 | 5/5 | 1.0 | 93.7 |
| downscale 60% | yes | 0.842 | 0.889 | 5/5 | 1.0 | 94.0 |
| downscale 45% | no | 0.474 | 0.75 | 0/5 | 0.0 | 82.7 |
| downscale 45% | yes | 0.895 | 0.944 | 3/5 | 0.88 | 94.2 |
| JPEG quality 30 | no | 0.895 | 0.895 | 5/5 | 1.0 | 94.5 |
| JPEG quality 30 | yes | 0.895 | 0.895 | 5/5 | 1.0 | 94.5 |
| 60% + JPEG 40 + blur | no | 0.526 | 0.909 | 0/5 | 0.32 | 90.3 |
| 60% + JPEG 40 + blur | yes | 0.684 | 0.929 | 0/5 | 0.6 | 93.3 |
