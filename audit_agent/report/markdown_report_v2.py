"""Markdown report for the v2 pipeline: ordered by risk priority, with the
evidence behind each score (CVSS, KEV, EPSS, reachability, exposure)."""
from datetime import datetime

from audit_agent.models_ext import DependencyFinding
from audit_agent.pipeline import PRIORITY_ORDER, AuditRun

PRIORITY_LABEL = {
    "P1": "P1: fix now",
    "P2": "P2: fix this sprint",
    "P3": "P3: plan a fix",
    "P4": "P4: backlog",
}


def _highest(versions: list[str]) -> str:
    try:
        from packaging.version import Version
        return str(max(versions, key=Version))
    except Exception:
        return versions[-1] if versions else ""


def _package_table(run: AuditRun) -> list[str]:
    """One row per vulnerable package. Each CVE stays a separate finding in
    the report; this table only shows which ones one upgrade fixes."""
    packages: dict[tuple[str, str, str], list] = {}
    for t in run.triaged:
        f = t.finding
        if isinstance(f, DependencyFinding) and not t.is_false_positive:
            packages.setdefault((f.package, f.version, f.ecosystem), []).append(f)
    if not packages:
        return []
    out = ["## Vulnerable packages", "",
           "Each vulnerability is reported separately below; this table shows which ones one upgrade fixes.", "",
           "| Package | Version | Ecosystem | Vulnerabilities | Upgrade to |", "|---|---|---|---|---|"]
    for (name, version, eco), fs in sorted(packages.items(), key=lambda kv: -len(kv[1])):
        ids = ", ".join(sorted({f.rule_id for f in fs}))
        fixed = _highest(sorted({v for f in fs for v in f.fixed_versions})) or "no fix published"
        out.append(f"| {name} | {version} | {eco} | {len(fs)}: {ids} | {fixed} |")
    return out + [""]


def _fmt_bool(v):
    return "yes" if v else ("no" if v is False else "n/a")


def build_report_v2(run: AuditRun, target: str) -> str:
    s = run.summary()
    real = run.real_findings()
    lines = [
        "# Security Audit Report",
        "",
        f"**Target:** `{target}`  ",
        f"**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M')}  ",
        f"**Model:** {run.model} (prompt {run.prompt})  ",
        f"**Code rules:** {run.rules_used or 'n/a'}  ",
        f"**Raw findings:** {s['raw']} -> **Real issues:** {s['real']} "
        f"({s['exact_duplicates']} duplicates removed by rules, {s['ai_duplicates']} duplicates found by AI, "
        f"{s['false_positives']} false positives, {s['from_memory']} verdicts from memory)",
        "",
    ]

    if s["by_priority"]:
        lines += ["## Summary", "", "| Priority | Issues |", "|---|---|"]
        lines += [f"| {PRIORITY_LABEL[p]} | {s['by_priority'][p]} |" for p in PRIORITY_ORDER]
        lines.append("")

    lines += _package_table(run)

    if run.notes:
        lines += ["### Data sources", ""] + [f"- {n}" for n in run.notes] + [""]

    current = None
    for t in real:
        f, risk = t.finding, run.risk_of(t.finding)
        group = risk.priority if risk else "Unscored"
        if group != current:
            current = group
            lines += [f"## {PRIORITY_LABEL.get(group, group)}", ""]

        path = run._rel(f.path) if f.path else ""
        where = f"{path}:{f.line}" if f.line else path
        title = f"{f.package} {f.version} ({f.rule_id})" if isinstance(f, DependencyFinding) else f.rule_id.split(".")[-1]
        lines.append(f"### {title}, {where}")
        meta = [f"AI severity: **{t.severity}**", f"confidence: {t.confidence}"]
        if risk:
            meta.insert(0, f"risk score: **{risk.score}/100**")
        lines += [" · ".join(meta), "", t.explanation, ""]

        if risk:
            lines += [
                "| CVSS | In CISA KEV | EPSS | Reachability | Exposure |",
                "|---|---|---|---|---|",
                f"| {risk.cvss if risk.cvss is not None else 'n/a'} | {_fmt_bool(risk.in_kev)} | "
                f"{f'{risk.epss:.1%}' if risk.epss is not None else 'n/a'} | {risk.reachability} | {risk.exposure} |",
                "",
            ]
            if risk.reasons:
                lines += ["Why: " + "; ".join(risk.reasons), ""]
        if f.snippet:
            lines += ["```", f.snippet, "```"]
        lines += [f"**Suggested fix:** {t.fix_suggestion}", ""]

    filtered = [t for t in run.triaged if t.is_false_positive or t.duplicate_of]
    if filtered or run.exact_dups or run.place_dups:
        lines += ["## Filtered out (duplicates / false positives)", ""]
        by_key = {t.finding.key(): t.finding for t in run.triaged}
        for t in filtered:
            if t.is_false_positive:
                reason = "false positive"
            else:
                orig = by_key.get(t.duplicate_of)
                reason = (f"duplicate of `{orig.rule_id}` at {run._rel(orig.path)}:{orig.line}"
                          if orig else f"duplicate of {t.duplicate_of}")
            lines.append(f"- `{t.finding.rule_id}` at {run._rel(t.finding.path)}:{t.finding.line}: {reason}")
        for dup, orig in run.exact_dups:
            lines.append(f"- `{dup.rule_id}` at {run._rel(dup.path)}:{dup.line}: exact repeat")
        for dup, orig in run.place_dups:
            lines.append(f"- `{dup.rule_id}` at {run._rel(dup.path)}:{dup.line}: same issue on the same line as "
                         f"`{orig.rule_id}` ({orig.tool})")
        lines.append("")

    if run.validation_issues:
        lines += ["## AI response validation", "",
                  "Problems found in the model's output and how they were handled:", ""]
        lines += [f"- {i}" for i in run.validation_issues] + [""]

    return "\n".join(lines)
