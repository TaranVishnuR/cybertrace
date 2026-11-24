# Dataset catalogue

Do not download every dataset at once. Verify the release, terms/licence, README and data dictionary first. Keep raw files out of Git.

## Primary: phishing / online fraud
- **Nazario phishing corpus** — phishing-email research examples; older corpus, check availability and reuse terms: http://monkey.org/~jose/phishing/
- **SpamAssassin Public Corpus** — useful email parsing/spam baseline, but spam is not synonymous with phishing: https://spamassassin.apache.org/old/publiccorpus/
- **Enron email corpus** — primarily legitimate email; not a phishing dataset: https://www.cs.cmu.edu/~enron/
- Create clearly labelled synthetic SMS/screenshots for the actual multimodal workflow.

## Primary: insider threat / potential exfiltration
- **CMU/SEI CERT Insider Threat Test Dataset** — synthetic background and malicious-actor activity with answer keys; select one release (e.g. r4.2), inspect release README and answer key: https://doi.org/10.1184/R1/12841247.v1
- Start with logon, device and file activity records; some files are large.

## Extension: cyberbullying / online threats
- **Jigsaw Toxic Comment Classification** — toxicity benchmark, not automatically cyberbullying and lacks repeated-target interaction context in its basic task: https://www.kaggle.com/c/jigsaw-toxic-comment-classification-challenge
- **HateXplain** — hate/offensive-content research, not a direct cyberbullying benchmark: https://github.com/hate-alert/HateXplain
- Prefer a dataset with interaction context, recipient/target, repeated messages and suitable labels before making cyberbullying claims.

## Extension: ransomware incident reconstruction
- **Marková et al. (2024), Windows OS forensic artefacts** — NTFS and Windows event-log-derived records from CTF forensic images; not a ransomware-labelled dataset. Mendeley Data v1 is CC BY 4.0: https://data.mendeley.com/datasets/8dfh724hvc/1
- Use benign synthetic event logs for ransomware-like chronology experiments; never execute malware.

## Acquisition checklist
1. Open source landing page; verify version, terms and citation.
2. Download into data/raw/<scenario>/ and preserve the original archive.
3. Extract to a separate folder.
4. Record SHA-256, date, release, licence, selected files in data/DATASET_REGISTER.csv.
5. Do not commit raw datasets or private evidence.

## Verified source notes
SEI describes CERT as synthetic background and malicious-actor data and points to the DOI above. Marková et al. describe NTFS and Windows event-log artifacts from CTF forensic images; the Mendeley Data page states CC BY 4.0.
