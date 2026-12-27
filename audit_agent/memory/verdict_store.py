"""Verdict memory: a small NoSQL document store of already-judged findings.

Every verdict the AI gives (and every verdict a person confirms) is saved
as a JSON document in a TinyDB database, keyed by a fingerprint of the
exact problem:

  rule (last part of the id) + category + the flagged code + the
  surrounding code (line numbers removed, whitespace normalised)

so the same line in the same context gets the same answer on the next
scan, by any model, without another API call. Moving the code to a
different line or file keeps the fingerprint; changing the code or its
surroundings changes it, so a stale verdict is never reused for code that
is now different. Dependency findings are keyed by package, version and
vulnerability id.

Documents:
  {fingerprint, category, rule, path, line, snippet (secrets masked),
   verdict: {severity, is_false_positive, confidence, explanation, fix_suggestion},
   source: "ai" | "reviewed", model, prompt, created, updated, hits}

"reviewed" verdicts (set by a person with `python -m audit_agent.memory mark`)
always win over AI verdicts and are never overwritten by the AI.

The database lives at ~/.threatflow/verdicts.json (override with
THREATFLOW_MEMORY). Turn memory off with --no-memory (CLI) or
AUDIT_MEMORY=0 (web). The accuracy evaluation never uses it.
"""
import hashlib
import os
import re
import time
from pathlib import Path

from tinydb import Query, TinyDB

from audit_agent.knowledge import kb
from audit_agent.models import Finding, TriagedFinding

_LINE_NO = re.compile(r"^\s*\d+\s\|\s?", re.M)
_SPACE = re.compile(r"\s+")


def default_path() -> Path:
    p = Path(os.environ.get("THREATFLOW_MEMORY") or Path.home() / ".threatflow" / "verdicts.json")
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def _norm(code: str) -> str:
    return _SPACE.sub(" ", _LINE_NO.sub("", code or "")).strip()


def fingerprint(f: Finding) -> str:
    if f.tool == "dependency":
        ids = sorted({i.upper() for i in (getattr(f, "vuln_ids", None) or [f.rule_id])})
        key = "|".join(["dep", (getattr(f, "package", "") or "").lower(), getattr(f, "version", ""), ",".join(ids)])
    else:
        key = "|".join([f.tool, f.rule_id.split(".")[-1], kb.classify(f), _norm(f.snippet), _norm(f.context)])
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:24]


class VerdictStore:
    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else default_path()
        self.db = TinyDB(self.path, encoding="utf-8", indent=1, ensure_ascii=False)   # Windows defaults to a legacy code page
        self.q = Query()

    def close(self) -> None:
        self.db.close()

    # ------------------------------------------------------------ lookup

    def get(self, f: Finding) -> dict | None:
        doc = self.db.get(self.q.fingerprint == fingerprint(f))
        return dict(doc) if doc else None

    def recall(self, f: Finding) -> TriagedFinding | None:
        """A TriagedFinding from memory, or None. Counts the hit."""
        doc = self.get(f)
        if not doc:
            return None
        self.db.update({"hits": doc.get("hits", 0) + 1}, self.q.fingerprint == doc["fingerprint"])
        v = doc["verdict"]
        who = "reviewed by a person" if doc["source"] == "reviewed" else f"AI ({doc.get('model', '?')})"
        return TriagedFinding(
            finding=f,
            severity=v["severity"],
            is_false_positive=v["is_false_positive"],
            confidence=v["confidence"],
            explanation=v["explanation"] + f" [Remembered verdict, {who}.]",
            fix_suggestion=v["fix_suggestion"],
        )

    # ------------------------------------------------------------- store

    def remember(self, t: TriagedFinding, model: str, prompt: str) -> bool:
        """Save an AI verdict. Skips duplicates (they depend on the other
        findings in the batch), low-confidence and fallback verdicts, and
        never overwrites a reviewed verdict. Returns True if saved."""
        if t.duplicate_of or t.confidence == "low" or t.explanation.startswith("The AI didn't return"):
            return False
        fp = fingerprint(t.finding)
        existing = self.db.get(self.q.fingerprint == fp)
        if existing and existing.get("source") == "reviewed":
            return False
        now = time.strftime("%Y-%m-%d %H:%M:%S")
        doc = {
            "fingerprint": fp,
            "category": kb.classify(t.finding),
            "rule": t.finding.rule_id,
            "path": t.finding.path.replace("\\", "/"),
            "line": t.finding.line,
            "snippet": t.finding.snippet[:300],
            "verdict": {
                "severity": t.severity,
                "is_false_positive": t.is_false_positive,
                "confidence": t.confidence,
                "explanation": t.explanation,
                "fix_suggestion": t.fix_suggestion,
            },
            "source": "ai",
            "model": model,
            "prompt": prompt,
            "updated": now,
        }
        if existing:
            self.db.update(doc, self.q.fingerprint == fp)
        else:
            self.db.insert({**doc, "created": now, "hits": 0})
        return True

    def mark(self, fp_prefix: str, *, real: bool, severity: str | None = None, note: str = "") -> int:
        """A person's verdict for every document whose fingerprint starts
        with fp_prefix. Returns how many were changed."""
        docs = self.db.search(self.q.fingerprint.test(lambda v: v.startswith(fp_prefix)))
        for doc in docs:
            v = dict(doc["verdict"])
            v["is_false_positive"] = not real
            v["confidence"] = "high"
            if severity:
                v["severity"] = severity
            if note:
                v["explanation"] = note
            self.db.update({"verdict": v, "source": "reviewed", "updated": time.strftime("%Y-%m-%d %H:%M:%S")},
                           self.q.fingerprint == doc["fingerprint"])
        return len(docs)

    def forget(self, fp_prefix: str) -> int:
        return len(self.db.remove(self.q.fingerprint.test(lambda v: v.startswith(fp_prefix))))

    def clear(self, only_ai: bool = False) -> int:
        if only_ai:
            return len(self.db.remove(self.q.source == "ai"))
        n = len(self.db)
        self.db.truncate()
        return n

    def all(self) -> list[dict]:
        return [dict(d) for d in self.db.all()]
