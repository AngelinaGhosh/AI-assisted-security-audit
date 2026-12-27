"""Knowledge-base prompt and verdict memory."""
import json
from types import SimpleNamespace

from audit_agent.knowledge import kb
from audit_agent.memory import VerdictStore, fingerprint
from audit_agent.models import Finding, TriagedFinding
from audit_agent.models_ext import DependencyFinding
from audit_agent.triage import prompts_v3, validated_triage


def f(rule, message="m", tool="semgrep", snippet="x = 1", context="  10 | x = 1", line=10, path="app.py"):
    return Finding(tool, rule, path, line, message, "ERROR", snippet=snippet, context=context)


# ---------------------------------------------------------- knowledge base

def test_every_category_document_is_complete():
    for cat, doc in kb.load().items():
        for key in ("what", "real_when", "false_positive_when", "severity", "fix"):
            assert doc.get(key), (cat, key)


def test_classification():
    assert kb.classify(f("py-sql-injection")) == "sql-injection"
    assert kb.classify(f("python.lang.security.audit.formatted-sql-query.formatted-sql-query")) == "sql-injection"
    assert kb.classify(f("demo.secret-like-variable-name")) == "secret"
    assert kb.classify(f("gitleaks.stripe-access-token", tool="secret")) == "secret"
    assert kb.classify(f("py-jwt-signature-not-verified", message="anyone can forge tokens")) == "auth-config"
    assert kb.classify(DependencyFinding("dependency", "CVE-1", "r", 0, "m", "HIGH")) == "dependency-cve"
    assert kb.classify(f("something-unknown")) == "other"


def test_prompt_contains_only_the_categories_in_the_batch():
    prompt = prompts_v3.build_system_prompt(["sql-injection", "secret"])
    assert "### sql-injection" in prompt and "### secret" in prompt
    assert "### ssrf" not in prompt and "### weak-hash" not in prompt
    assert "FALSE POSITIVE only when" in prompt and "NOT a reason to dismiss" in prompt


class Capture:
    def __init__(self):
        self.calls = []
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self.create))

    def create(self, **kw):
        self.calls.append(kw)
        payload = json.loads(kw["messages"][1]["content"].split("\n\n", 1)[1])
        out = [{"id": p["id"], "severity": "High", "is_false_positive": False, "confidence": "high",
                "explanation": "real", "fix_suggestion": "fix", "duplicate_of": None} for p in payload]
        return SimpleNamespace(choices=[SimpleNamespace(finish_reason="stop",
                                                        message=SimpleNamespace(content=json.dumps({"findings": out})))])


def test_v3_sends_categories_and_their_rules():
    client = Capture()
    validated_triage.triage_batch(client, "m-v3", [f("py-sql-injection"), f("py-weak-hash")], prompt="v3")
    system, user = client.calls[0]["messages"]
    assert "### sql-injection" in system["content"] and "### weak-hash" in system["content"]
    assert '"category": "sql-injection"' in user["content"]


def test_v2_prompt_still_available_for_comparison():
    client = Capture()
    validated_triage.triage_batch(client, "m-v2", [f("py-sql-injection")], prompt="v2")
    assert "CATEGORY RULES" not in client.calls[0]["messages"][0]["content"]


# ---------------------------------------------------------- verdict memory

def triaged(finding, fp=False, confidence="high"):
    return TriagedFinding(finding, "High", fp, confidence, "because", "do this")


def test_fingerprint_ignores_line_numbers_but_not_code():
    a = f("py-sql-injection", snippet='q = "SELECT %s" % x', context='  30 | q = "SELECT %s" % x', line=30)
    moved = f("py-sql-injection", snippet='q = "SELECT %s" % x', context='  90 |   q = "SELECT %s" %  x', line=90, path="other.py")
    changed = f("py-sql-injection", snippet='q = "SELECT %s" % y', context='  30 | q = "SELECT %s" % y', line=30)
    assert fingerprint(a) == fingerprint(moved)
    assert fingerprint(a) != fingerprint(changed)


def test_remember_and_recall(tmp_path):
    store = VerdictStore(tmp_path / "v.json")
    finding = f("py-sql-injection", snippet="conn.execute(q)")
    assert store.recall(finding) is None
    assert store.remember(triaged(finding, fp=True), "groq:x", "v3")
    again = store.recall(f("py-sql-injection", snippet="conn.execute(q)"))
    assert again.is_false_positive and "Remembered verdict" in again.explanation
    assert store.all()[0]["hits"] == 1
    store.close()


def test_low_confidence_and_duplicates_are_not_remembered(tmp_path):
    store = VerdictStore(tmp_path / "v.json")
    assert not store.remember(triaged(f("a"), confidence="low"), "m", "v3")
    dup = triaged(f("b"))
    dup.duplicate_of = "x:y:1"
    assert not store.remember(dup, "m", "v3")
    assert store.all() == []
    store.close()


def test_reviewed_verdict_wins_over_ai(tmp_path):
    store = VerdictStore(tmp_path / "v.json")
    finding = f("py-weak-hash", snippet="hashlib.md5(body)")
    store.remember(triaged(finding, fp=False), "m", "v3")
    fp = fingerprint(finding)
    assert store.mark(fp[:8], real=False, note="cache key only") == 1
    assert not store.remember(triaged(finding, fp=False), "m2", "v3")      # AI can't overwrite a person
    recalled = store.recall(finding)
    assert recalled.is_false_positive and "reviewed by a person" in recalled.explanation
    store.close()


def test_pipeline_reuses_memory(tmp_path, monkeypatch):
    import os
    from audit_agent.pipeline import AuditRun
    from audit_agent.scanners import rules
    from audit_agent.triage.validated_triage import BatchResult

    calls = []

    def fake(findings, model=None, risks=None, **kw):
        calls.append(len(findings))
        yield BatchResult([triaged(x) for x in findings])

    samples = os.path.join(rules.ROOT, "demo", "eval", "samples")
    kwargs = dict(rules="baseline", deps=False, secrets=False, enrich=False, triage_fn=fake,
                  memory_path=tmp_path / "v.json")
    first = AuditRun(samples, **kwargs)
    list(first.events())
    second = AuditRun(samples, **kwargs)
    list(second.events())
    assert sum(calls) == len(first.triaged)                # second scan sent nothing to the AI
    assert second.from_memory == len(second.triaged) > 0


def test_memory_saves_non_ascii_on_any_system(tmp_path):
    """Windows opens files with a legacy code page by default; model
    explanations often contain characters like a non-breaking hyphen."""
    import os
    import subprocess
    import sys
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    code = (
        "from audit_agent.memory import VerdictStore;"
        "from audit_agent.models import Finding, TriagedFinding;"
        f"s = VerdictStore({str(tmp_path / 'v.json')!r});"
        "f = Finding('semgrep','r','a.py',1,'m','ERROR',snippet='x');"
        "s.remember(TriagedFinding(f,'High',False,'high','non\\u2011breaking \\u2014 \\u00fc','fix'),'m','v3');"
        "print(s.recall(f).explanation[:3])"
    )
    env = {**os.environ, "PYTHONCOERCECLOCALE": "0", "LC_ALL": "C", "PYTHONPATH": root}
    env.pop("PYTHONUTF8", None)
    out = subprocess.run([sys.executable, "-X", "utf8=0", "-c", code], capture_output=True,
                         text=True, encoding="utf-8", errors="replace", env=env, cwd=root)
    assert out.returncode == 0, out.stderr[-600:]


def test_knowledge_base_does_not_leak_the_evaluation_answers():
    """The prompt's examples must not contain code from the evaluation
    samples, or the accuracy test would partly be showing the model the
    answers."""
    import re
    from pathlib import Path
    samples = Path(kb.KB_FILE).parents[2] / "demo" / "eval" / "samples"
    norm = lambda s: re.sub(r"\s+", "", s)
    sample_lines = {norm(line) for f in samples.glob("*.*") for line in f.read_text(encoding="utf-8").splitlines()
                    if len(norm(line)) > 15}
    for cat, doc in kb.load().items():
        texts = [ex["code"] for ex in doc.get("examples", [])] + doc["false_positive_when"] + doc["real_when"]
        for text in texts:
            for line in text.splitlines():
                assert norm(line) not in sample_lines, (cat, line)
                for sample in sample_lines:
                    assert not (len(norm(line)) > 25 and norm(line) in sample), (cat, line)
