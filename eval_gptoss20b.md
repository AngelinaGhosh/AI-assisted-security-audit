# ThreatFlow triage accuracy

Dataset: 36 scanner findings from demo/eval/samples, 36 labelled items. Runs per model: 1.

| Metric | scanner only (no AI) | groq:openai/gpt-oss-20b (v3) | groq:openai/gpt-oss-20b (v2) |
|---|---|---|---|
| Real issues kept | 29/29 (100%) | 29/29 (100%) | 29/29 (100%) |
| False positives caught | 0/5 (0%) | 4/5 (80%) | 1/5 (20%) |
| Duplicates merged correctly | 0/1 (0%) | 1/1 (100%) | 1/1 (100%) |
| Wrong merges proposed by model | 0 | 0 | 0 |
| Wrong merges in final result | 0 | 0 | 0 |
| Severity agreement | 17/17 (100%) | 17/17 (100%) | 16/17 (94%) |
| Overall accuracy | 29/35 (83%) | 34/35 (97%) | 31/35 (89%) |
| AI response problems fixed | 0 | 0 | 0 |
| Findings without a usable verdict | 0 | 0 | 0 |
| Time (s) | 0 | 79.7 | 128.1 |

Mistakes by groq:openai/gpt-oss-20b (v3):

- js-md5-fingerprint: false positive judged real (Medium)

Mistakes by groq:openai/gpt-oss-20b (v2):

- js-md5-fingerprint: false positive judged real (Medium)
- js-sqli-constant: false positive judged real (High)
- py-cmd-constant: false positive judged real (Low)
- py-sqli-constant: false positive judged real (Low)
