"""Deduplication must never merge different vulnerabilities.

Reproduces the mentor's report: the model merged several different CVEs
because they affect the same package."""
import json
from types import SimpleNamespace

from audit_agent.models import Finding
from audit_agent.models_ext import DependencyFinding
from audit_agent.pipeline import same_place_duplicates
from audit_agent.triage import validated_triage
from audit_agent.triage.dedup_rules import same_issue


def dep(cve, package="flask", aliases=()):
    return DependencyFinding("dependency", cve, "requirements.txt", 0, f"{package} {cve}", "HIGH",
                             package=package, version="0.12", ecosystem="PyPI",
                             vuln_ids=[cve, *aliases], fixed_versions=["2.3.2"])


def code(rule, line, tool="semgrep", path="app.py", message="msg"):
    return Finding(tool, rule, path, line, message, "ERROR")


def test_different_cves_in_same_package_are_not_duplicates():
    ok, why = same_issue(dep("CVE-2019-1010083"), dep("CVE-2018-1000656"))
    assert not ok and "different vulnerabilities" in why


def test_same_cve_under_an_alias_is_a_duplicate():
    a = dep("GHSA-562c-5r94-xh97", aliases=["CVE-2018-1000656"])
    assert same_issue(a, dep("CVE-2018-1000656"))[0]


def test_different_packages_are_not_duplicates():
    assert not same_issue(dep("CVE-1", "flask"), dep("CVE-1", "jinja2"))[0]


def test_code_duplicates_need_the_same_place():
    assert same_issue(code("gitleaks.generic-api-key", 16, tool="secret"), code("hardcoded-api-key", 16))[0]
    assert same_issue(code("a", 10, tool="secret"), code("b", 11))[0]                  # two tools, 1 line apart
    assert not same_issue(code("sql-injection", 23), code("sql-injection", 80))[0]    # same bug type, other function
    assert not same_issue(code("sqli", 10), code("xss", 11))[0]                        # same tool, different rules, different lines
    assert not same_issue(code("sqli", 10, path="a.py"), code("sqli", 10, path="b.py"))[0]
    assert same_issue(code("x", 5, path="src\\app.py"), code("y", 5, path="./src/app.py"))[0]
    assert not same_issue(dep("CVE-1"), code("x", 0))[0]


def test_rule_based_merge_only_same_line_and_category():
    secret = code("gitleaks.stripe-access-token", 25, tool="secret")
    semgrep_secret = code("py-hardcoded-secret", 25)
    sqli_a = code("py-sql-injection", 32)
    sqli_b = code("py-sql-injection", 40)
    xss_same_line = code("py-tainted-xss", 40)
    deps = [dep("CVE-2018-1000656"), dep("CVE-2019-1010083")]
    kept, dups = same_place_duplicates([semgrep_secret, secret, sqli_a, sqli_b, xss_same_line, *deps])
    assert dups == [(semgrep_secret, secret)]          # only the two scanners on one secret
    assert len(kept) == 6


class FakeClient:
    def __init__(self, text):
        self.text = text
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self.create))

    def create(self, **kw):
        return SimpleNamespace(choices=[SimpleNamespace(finish_reason="stop", message=SimpleNamespace(content=self.text))])


def verdict(i, dup=None):
    return {"id": i, "severity": "High", "is_false_positive": False, "confidence": "high",
            "explanation": "x", "fix_suggestion": "Upgrade", "duplicate_of": dup}


def test_model_over_merging_is_rejected_end_to_end():
    batch = [dep("CVE-2018-1000656"), dep("CVE-2019-1010083"), dep("CVE-2023-30861"),
             code("gitleaks.generic-api-key", 16, tool="secret"), code("hardcoded-api-key", 16)]
    # what the model actually did: every flask CVE "duplicate of" the first
    reply = json.dumps({"findings": [verdict(0), verdict(1, 0), verdict(2, 0), verdict(3), verdict(4, 3)]})
    result = validated_triage.triage_batch(FakeClient(reply), "m-dedup", batch)
    dups = [t.duplicate_of for t in result.triaged]
    assert dups[:3] == [None, None, None]                 # all three CVEs kept
    assert dups[4] == batch[3].key()                      # same-line secret merge kept
    assert sum("rejected duplicate" in i for i in result.issues) == 2
