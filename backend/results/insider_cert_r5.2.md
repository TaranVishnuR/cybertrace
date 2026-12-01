## Insider threat: 5.2 (2000 users, 67,566,656 log rows, 2809.2 s)

| Method | Flagged | Precision | Recall | F1 |
|---|---|---|---|---|
| CyberTrace v1 (personal baselines + scenario patterns; untuned) | 1096 | 0.085 | 0.939 | 0.156 |
| CyberTrace v2 (capped repeats; a flag needs an action; P4) | 659 | 0.106 | 0.707 | 0.185 |
| Baseline (static rules, no personal history) | 286 | 0.189 | 0.545 | 0.281 |

> v2 was written after seeing v1's r4.2 results, so its r4.2 numbers are in-sample. Its fair test is a release it was not designed on (e.g. r5.2).

### CyberTrace v1 (personal baselines + scenario patterns; untuned)

- Precision@99 (top-99 ranked users that are insiders): **0.202**
- Detected insiders with a flagged day inside their incident: 88/93

Ranking (for an investigator reviewing the highest-scoring users first):

| Average precision | Insiders in top 50 | top 100 | top 200 | Median insider rank |
|---|---|---|---|---|
| 0.128 | 0.03 | 0.212 | 0.313 | 408 of 2000 |

What the flags rest on (users can have several patterns):

| Pattern | Insiders flagged | Non-insiders flagged |
|---|---|---|
| P1 | 24 | 0 |
| P2 | 10 | 17 |
| P3 | 10 | 0 |
| none | 54 | 986 |

| Indicator present | Insiders flagged | Non-insiders flagged |
|---|---|---|
| job_search | 73 | 947 |
| other_pc | 39 | 155 |
| new_after_hours | 34 | 100 |
| file_spike | 5 | 28 |
| usb_spike | 4 | 10 |
| mass_email | 0 | 1 |
| new_usb | 38 | 0 |
| leak_site | 29 | 0 |
| keylogger | 10 | 0 |

| Scenario | Insiders | Detected (CyberTrace) | Detected (baseline) |
|---|---|---|---|
| 1 | 29 | 29 (1.0) | 29 |
| 2 | 30 | 29 (0.967) | 11 |
| 3 | 10 | 10 (1.0) | 10 |
| 4 | 30 | 25 (0.833) | 4 |

Missed insiders: ASH0298, CGF1056, JAL0811, JMM0613, NZL1395, WCW1013

### CyberTrace v2 (capped repeats; a flag needs an action; P4)

- Precision@99 (top-99 ranked users that are insiders): **0.192**
- Detected insiders with a flagged day inside their incident: 69/70

Ranking (for an investigator reviewing the highest-scoring users first):

| Average precision | Insiders in top 50 | top 100 | top 200 | Median insider rank |
|---|---|---|---|---|
| 0.154 | 0.111 | 0.192 | 0.333 | 310 of 2000 |

What the flags rest on (users can have several patterns):

| Pattern | Insiders flagged | Non-insiders flagged |
|---|---|---|
| P1 | 24 | 0 |
| P2 | 10 | 17 |
| P3 | 10 | 0 |
| P4 | 20 | 76 |
| none | 13 | 500 |

| Indicator present | Insiders flagged | Non-insiders flagged |
|---|---|---|
| ext_email_attach | 44 | 576 |
| job_search | 46 | 442 |
| other_pc | 34 | 94 |
| new_after_hours | 32 | 63 |
| file_spike | 5 | 29 |
| usb_spike | 4 | 8 |
| mass_email | 0 | 1 |
| new_usb | 38 | 0 |
| leak_site | 29 | 0 |
| keylogger | 10 | 0 |

| Scenario | Insiders | Detected (CyberTrace) | Detected (baseline) |
|---|---|---|---|
| 1 | 29 | 29 (1.0) | 29 |
| 2 | 30 | 11 (0.367) | 11 |
| 3 | 10 | 10 (1.0) | 10 |
| 4 | 30 | 20 (0.667) | 4 |

Missed insiders: BYO1846, CHP1711, CKP0630, CPD1525, DQM0809, GMB0400, GWG0497, HBP1076, HMS1658, HSN0675, HXP0976, ICB1354, ITA0159, JAL0811, JCC0016, KDC0996, LVF1626, MCP0611, MDS0680, MJR0711, NAH1366, OFS0030, OHS0036, RCG0584, RRS0056, SNK1280, TRC1838, VCF1602, ZIE0741
