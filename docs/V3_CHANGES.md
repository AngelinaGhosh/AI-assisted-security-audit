# ThreatFlow v3: changes from the second round of mentor feedback

## 1. Accuracy on other LLMs

**Feedback:** accuracy dropped when the API or model was changed; it had only been tested on one model.

- `audit_agent/triage/providers.py`: any model can be used with `provider:model` (Groq, OpenAI, Google Gemini, OpenRouter, local Ollama, or any OpenAI-compatible server). The request adapts automatically when a provider rejects a setting (`max_tokens` vs `max_completion_tokens`, `temperature`, JSON schema mode) and remembers it per model.
- `audit_agent/eval.py`: an accuracy evaluation. Every model gets the same frozen scanner findings for two labelled sample apps (`demo/eval/samples`) and is scored against the correct answers (`demo/eval/labels.json`): real issues kept, false positives caught, correct and wrong duplicate merges, severity agreement, overall accuracy, response errors and time, next to a "scanner only (no AI)" baseline.

```
python -m audit_agent.eval --models groq:openai/gpt-oss-120b gemini:<model> ollama:<model> --prompts v3 v2 --runs 3
```

## 2. Deduplication merged different vulnerabilities

**Feedback:** different vulnerabilities were merged because they affect the same package.

Cause: the duplicate decision was left entirely to the LLM, which treated different CVEs that share one upgrade as "the same issue" (in our own demo report, four Flask CVEs were merged into one).

- `audit_agent/triage/dedup_rules.py`: every duplicate the AI proposes is checked in code. It is accepted only for the same vulnerability ID (CVE/GHSA/OSV alias) in the same package, or the same file and line. Everything else is rejected, kept as a separate finding, and logged in the report.
- `pipeline.same_place_duplicates`: before the AI, two scanners flagging the same line for the same vulnerability type (e.g. Gitleaks and Semgrep on one hardcoded key) are merged by rule, without the AI.
- The prompt states exactly what counts as a duplicate, and the report adds a "Vulnerable packages" table: each CVE is still listed separately, and the table shows which ones one upgrade fixes.
- Findings on the same line are always kept in the same batch, so the AI can see them together.

## 3. No application-code findings

**Feedback:** scans of other folders showed no application-code findings.

Cause: the web UI applied the demo rule set (written only for the demo app) to every target.

- `audit_agent/scanners/rules.py`: rule sets `smart` (default), `auto`, `baseline`, `demo`. `smart` uses Semgrep's community rules for real projects, and the demo rules only for the demo app.
- `audit_agent/rules/baseline.yaml`: a built-in offline Semgrep ruleset (30 rules: SQL/command/code injection, deserialization, path traversal, SSRF, XSS, template injection, open redirect, weak hashing, disabled TLS checks, JWT, CSRF, secrets, debug mode) for Python, JavaScript/TypeScript, Java, Go and PHP, with taint tracking from request input. Used automatically when the community rules can't be downloaded, so code findings are found on any machine, online or not.
- `demo/eval/samples`: a Python shop backend and a Node.js API with real code vulnerabilities, to demonstrate it (23 code findings).
- `audit_agent/tools_setup.py`: one command installs OSV-Scanner and Gitleaks for Windows, macOS or Linux on x64 or ARM64 (including Apple Silicon), with checksum verification, so the tool runs the same on any computer.

## 4. Report

The 2-page report text is provided separately.

## 5. A precise prompt: what to do and what is a false positive

**Feedback:** give the LLM a prompt explaining exactly what needs to be done and what can be a false positive.

- `audit_agent/knowledge/vulnerabilities.json`: a vulnerability knowledge base, one document per vulnerability type (16 types), each with: what the issue is, when it is REAL, when it is a FALSE POSITIVE, what is NOT a reason to dismiss it, a severity guide, the fix, and worked examples of real vs false-positive code.
- `audit_agent/triage/prompts_v3.py`: the new prompt gives an explicit step-by-step procedure (trace where the value comes from, check the category's false-positive conditions, if unsure it is not a false positive, ...) and adds the knowledge-base rules **only for the vulnerability types in each batch**, so instructions are specific and the prompt stays small. Each finding is tagged with its category.
- The old prompt is kept (`--prompt v2`), so the evaluation can measure whether the new one is better.
- The knowledge-base examples are written separately from the evaluation samples, and a test (`test_knowledge_base_does_not_leak_the_evaluation_answers`) fails if any example code appears in them, so the accuracy comparison is fair. (An earlier draft reused 18 lines from the samples; it was caught and rewritten before any results were reported.)
- **Verdict memory** (`audit_agent/memory/`): a NoSQL document store (TinyDB) of verdicts already given, keyed by a fingerprint of the specific problem: rule, vulnerability type, the flagged code and the surrounding code. The same code in the same context gets the same verdict on the next scan, from any model and without another API call; if the code changes, it is judged again. A person can confirm or overrule a remembered verdict, and reviewed verdicts always win over the AI.

## Testing

- 70 automated tests, all offline. New ones cover: the mentor's dedup bug (a model that merges all CVEs of a package has all 9 wrong merges blocked), rule selection and fallback, the baseline rules finding all 23 expected code issues, the knowledge base and prompt, the verdict memory, provider error handling, the tool installer, and the evaluation (a perfect fake model scores 35/35).
- The tool installer was tested by downloading and verifying the Linux, Windows x64 and macOS ARM64 builds.
- Not tested here: real calls to Groq, Gemini, OpenAI, OpenRouter and Ollama, and Semgrep's online registry, because this workspace can't reach them. Those need one run on a normal internet connection (see the commands above).
