"""Hard rules for what may count as a duplicate.

The LLM suggests duplicates, but models over-merge: they treat different
CVEs in the same package as "the same issue" because one upgrade fixes
them all, or merge the same *kind* of bug found in two different places.
Those are separate vulnerabilities and must each be reported.

So every duplicate the model proposes is checked here, in code, and
rejected unless the two findings really are the same vulnerability:

- dependency findings: same package AND at least one shared vulnerability
  ID (CVE / GHSA / PYSEC / OSV alias)
- code and secret findings: same file AND same location (same line, or
  within LINE_WINDOW lines when two *different* scanners or the *same*
  rule report it, since tools disagree slightly on where a statement starts)
- a dependency finding never duplicates a code finding

Rejected merges are reported, not silently dropped.
"""
from pathlib import PurePath

from audit_agent.models import Finding

LINE_WINDOW = 2


def norm_path(path: str) -> str:
    return PurePath(path.replace("\\", "/")).as_posix().lower().lstrip("./")


def _is_dependency(f: Finding) -> bool:
    return f.tool == "dependency"


def _vuln_ids(f: Finding) -> set[str]:
    ids = set(getattr(f, "vuln_ids", None) or [])
    ids.add(f.rule_id)
    return {i.upper() for i in ids if i}


def _package(f: Finding) -> str:
    return (getattr(f, "package", "") or "").lower()


def same_issue(a: Finding, b: Finding) -> tuple[bool, str]:
    """Return (allowed, reason_if_not)."""
    if _is_dependency(a) or _is_dependency(b):
        if not (_is_dependency(a) and _is_dependency(b)):
            return False, "a dependency vulnerability can't be a duplicate of a code finding"
        pa, pb = _package(a), _package(b)
        if pa and pb and pa != pb:
            return False, f"different packages ({pa} vs {pb})"
        if not (_vuln_ids(a) & _vuln_ids(b)):
            where = f" in the same package ({pa})" if pa and pa == pb else ""
            return False, f"different vulnerabilities ({a.rule_id} vs {b.rule_id}){where}"
        return True, ""

    if norm_path(a.path) != norm_path(b.path):
        return False, "different files"
    if a.line == b.line:
        return True, ""
    close = abs(a.line - b.line) <= LINE_WINDOW
    if close and (a.tool != b.tool or a.rule_id == b.rule_id):
        return True, ""
    return False, f"different locations (line {a.line} vs line {b.line})"
