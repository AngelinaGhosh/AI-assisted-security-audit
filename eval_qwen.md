# ThreatFlow triage accuracy

Dataset: 36 scanner findings from demo/eval/samples, 36 labelled items. Runs per model: 1.

| Metric | scanner only (no AI) | groq:qwen/qwen3.8-27b (v3) | groq:qwen/qwen3.8-27b (v2) |
|---|---|---|---|
| Real issues kept | 29/29 (100%) | 29/29 (100%) | 29/29 (100%) |
| False positives caught | 0/5 (0%) | 5/5 (100%) | 3/5 (60%) |
| Duplicates merged correctly | 0/1 (0%) | 1/1 (100%) | 1/1 (100%) |
| Wrong merges proposed by model | 0 | 0 | 0 |
| Wrong merges in final result | 0 | 0 | 0 |
| Severity agreement | 17/17 (100%) | 17/17 (100%) | 17/17 (100%) |
| Overall accuracy | 29/35 (83%) | 35/35 (100%) | 33/35 (94%) |
| AI response problems fixed | 0 | 0 | 0 |
| Findings without a usable verdict | 0 | 0 | 0 |
| Time (s) | 0 | 166.6 | 206 |

Mistakes by groq:qwen/qwen3.8-27b (v2):

- js-md5-fingerprint: false positive judged real (Medium)
- py-sqli-constant: false positive judged real (Low)
