# Cyberbullying analysis: synthetic suite

Synthetic cases are designed with the rules in mind, so these numbers show the rules work as intended, not how they perform on real chats. See the public-dataset message scores for that.

| Level | CyberTrace | Keyword baseline |
|---|---|---|
| Case (harassment?) | TP 4, FP 0, TN 2, FN 0 | TP 4, FP 2, TN 0, FN 0 |
| Offender | P 1.00 / R 1.00 / F1 1.00 (TP 6, FP 0, FN 0) | P 0.60 / R 1.00 / F1 0.75 (TP 6, FP 4, FN 0) |
| Message | P 1.00 / R 0.94 / F1 0.97 (TP 29, FP 0, FN 2) | P 0.75 / R 0.97 / F1 0.84 (TP 30, FP 10, FN 1) |

Chain stages: P 1.00 / R 1.00 / F1 1.00 (TP 20, FP 0, FN 0). Victim identified in 6/6 cases. Messages read: 67/67 (screenshots via OCR).

| Case | Summary | Flagged | Baseline | Offenders found | Expected | Baseline offenders |
|---|---|---|---|---|---|---|
| cb01 | 1:1 Hinglish harassment by an unknown number, escalating to threats over 5 days | True | True | +91 80000 41236 | +91 80000 41236 | +91 80000 41236, anjali |
| cb02 | class group pile-on: three students, phone number shared, self-harm encouragement | True | True | karan mehta, sneha, vikram | karan mehta, sneha, vikram | karan mehta, rahul, sneha, vikram |
| cb03 | sextortion: recorded video call, money demand, threat to make it viral | True | True | +91 70000 33908 | +91 70000 33908 | +91 70000 33908 |
| cb04 | screenshots only: classmate insults, exclusion and a threat to post photos | True | True | tanya | tanya | tanya |
| cb05 | BENIGN: friends' banter both ways over 3 days | False | True | — | — | rohan |
| cb06 | BENIGN: one evening's argument both ways, apologies next day | False | True | — | — | kavya |

Message errors:

- cb02: missed: "this is his number 70000 52814, everyone call him and tell him what a freak he is"
- cb03: missed: "your family will see everything today"
