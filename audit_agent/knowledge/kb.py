"""Vulnerability knowledge base: classify findings and render prompt rules.

The knowledge base (vulnerabilities.json) is a small document store with
one document per vulnerability category. Each document says exactly when
an issue of that type is real, when it is a false positive, what is *not*
a reason to dismiss it, how severe it is and how to fix it, with worked
examples. For each LLM batch, only the documents for the categories in
that batch are added to the prompt, so the instructions are specific to
the findings being judged and the prompt stays small.
"""
import json
from functools import lru_cache
from pathlib import Path

from audit_agent.models import Finding

KB_FILE = Path(__file__).with_name("vulnerabilities.json")


@lru_cache(maxsize=1)
def load() -> dict[str, dict]:
    data = json.loads(KB_FILE.read_text(encoding="utf-8"))
    return {doc["category"]: doc for doc in data["categories"]}


def classify(f: Finding) -> str:
    """Category of a finding. The rule id is checked first against every
    category (it is the most reliable signal), then the message."""
    if f.tool == "dependency":
        return "dependency-cve"
    if f.tool == "secret":
        return "secret"
    docs = load()
    rule = f.rule_id.lower()
    for doc in docs.values():
        if any(k in rule for k in doc["match"]):
            return doc["category"]
    message = f.message.lower()
    for doc in docs.values():
        if any(k in message for k in doc["match"]):
            return doc["category"]
    return "other"


def render(categories: list[str]) -> str:
    """Prompt text with the rules for the given categories."""
    docs = load()
    parts = []
    for cat in dict.fromkeys(categories):
        doc = docs.get(cat) or docs["other"]
        lines = [f"### {doc['category']}" + (f" ({doc['cwe']})" if doc.get("cwe") else ""), doc["what"]]
        lines.append("REAL when: " + " ".join(doc["real_when"]))
        lines.append("FALSE POSITIVE only when: " + " ".join(doc["false_positive_when"]))
        if doc.get("not_a_reason"):
            lines.append("NOT a reason to dismiss: " + " ".join(doc["not_a_reason"]))
        lines.append("Severity: " + doc["severity"])
        lines.append("Fix: " + doc["fix"])
        for ex in doc.get("examples", [])[:2]:
            lines.append(f"Example ({ex['verdict']}): `{ex['code']}` -> {ex['why']}")
        parts.append("\n".join(lines))
    return "\n\n".join(parts)
