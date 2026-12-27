"""Rule selection: real projects must get application-code findings."""
import os

import audit_agent.pipeline as pipeline
from audit_agent.models import TriagedFinding
from audit_agent.scanners import rules
from audit_agent.scanners.semgrep_scanner_v2 import run_semgrep
from audit_agent.triage.validated_triage import BatchResult

SAMPLES = os.path.join(rules.ROOT, "demo", "eval", "samples")


def test_demo_rules_only_for_the_demo_app():
    assert rules.resolve_rules("smart", rules.DEMO_TARGET) == (str(rules.DEMO_RULES), False)
    assert rules.resolve_rules("smart", "/some/other/project") == ("auto", True)
    assert rules.resolve_rules("baseline", "/x") == (str(rules.BASELINE_RULES), False)


def test_baseline_rules_find_application_code_issues():
    found = {(os.path.basename(f.path), f.line, f.rule_id.split(".")[-1]) for f in run_semgrep(SAMPLES, str(rules.BASELINE_RULES))}
    for expected in [("shop_app.py", 32, "py-sql-injection"), ("shop_app.py", 40, "py-sql-injection"),
                     ("shop_app.py", 41, "py-tainted-xss"), ("shop_app.py", 53, "py-tainted-path"),
                     ("shop_app.py", 59, "py-tainted-ssrf"), ("shop_app.py", 93, "py-template-injection"),
                     ("server.js", 13, "js-sql-injection"), ("server.js", 22, "js-command-injection"),
                     ("server.js", 26, "js-tainted-express"), ("server.js", 30, "js-code-injection")]:
        assert expected in found, expected
    assert len(found) == 23


def fake_triage(findings, model=None, risks=None, **kw):
    yield BatchResult([TriagedFinding(f, "High", False, "high", "x", "y") for f in findings])


def test_falls_back_to_baseline_when_registry_is_unreachable(monkeypatch):
    calls = []
    real = pipeline.run_semgrep

    def flaky(root, config):
        calls.append(config)
        if config == "auto":
            raise RuntimeError("semgrep failed: could not reach semgrep.dev")
        return real(root, config)

    monkeypatch.setattr(pipeline, "run_semgrep", flaky)
    run = pipeline.AuditRun(SAMPLES, rules="smart", deps=False, secrets=False, enrich=False,
                            triage_fn=fake_triage, memory=False)
    list(run.events())
    assert calls == ["auto", str(rules.BASELINE_RULES)]
    assert run.rules_used == rules.LABELS["baseline"]
    assert len([f for f in run.findings if f.tool == "semgrep"]) == 23
    assert any("unavailable" in n for n in run.notes)


def test_tools_setup_knows_every_platform():
    from audit_agent import tools_setup
    sums = "abc  gitleaks_8.30.1_windows_x64.zip\ndef *osv-scanner_darwin_arm64\n"
    assert tools_setup._checksum(sums, "gitleaks_8.30.1_windows_x64.zip") == "abc"
    assert tools_setup._checksum(sums, "osv-scanner_darwin_arm64") == "def"
    system, arch = tools_setup.detect()
    assert system in ("windows", "darwin", "linux") and arch in ("amd64", "arm64")
