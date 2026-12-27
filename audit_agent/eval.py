"""Measure triage accuracy and compare LLMs (and prompts) against known answers.

    python -m audit_agent.eval --models groq:openai/gpt-oss-120b gemini:<model> ollama:<model>
    python -m audit_agent.eval --models groq:openai/gpt-oss-120b --prompts v3 v2

Every model gets exactly the same input: the scanner findings for the
labelled sample apps in demo/eval/samples, frozen in demo/eval/findings.json,
so differences in the results come only from the model and the prompt.
Verdict memory is never used here. Each run is scored against
demo/eval/labels.json:

  real issues kept         real vulnerabilities the model kept (not dismissed or merged away)
  false positives caught   safe look-alikes the model correctly dismissed
  duplicates merged        the true duplicate pair merged correctly
  wrong merges proposed    different vulnerabilities the model tried to merge
                           (blocked by the code-level duplicate check)
  wrong merges in result   different vulnerabilities still merged in the final output
  severity agreement       real issues given an acceptable severity
  overall accuracy         all labelled items judged correctly

A "scanner only (no AI)" row is included as the baseline: it keeps
everything and dismisses nothing, which shows what the AI step adds.

--refresh re-scans the samples (Semgrep baseline rules, Gitleaks, and
OSV-Scanner if installed) and rewrites findings.json.
"""
import argparse
import json
import os
import statistics
import sys
import tempfile
import time
from dataclasses import asdict
from pathlib import Path

from dotenv import load_dotenv

from audit_agent.enrichment import enrich_findings
from audit_agent.models import Finding, TriagedFinding
from audit_agent.models_ext import DependencyFinding
from audit_agent.scanners.rules import BASELINE_RULES, ROOT
from audit_agent.triage import providers
from audit_agent.triage.validated_triage import _FALLBACK_SEVERITY, plan_batches, triage_batch

EVAL_DIR = ROOT / "demo" / "eval"
SAMPLES = EVAL_DIR / "samples"
FINDINGS_FILE = EVAL_DIR / "findings.json"
LABELS_FILE = EVAL_DIR / "labels.json"
SCANNER_ONLY = "scanner only (no AI)"


# ------------------------------------------------------------ dataset

def _to_dict(f: Finding) -> dict:
    d = asdict(f)
    d["kind"] = "dependency" if isinstance(f, DependencyFinding) else "finding"
    d["path"] = os.path.relpath(os.path.abspath(f.path), SAMPLES).replace("\\", "/")
    return d


def load_findings() -> list[Finding]:
    data = json.loads(FINDINGS_FILE.read_text(encoding="utf-8"))
    out: list[Finding] = []
    for d in data["findings"]:
        d = dict(d)
        kind = d.pop("kind")
        d["path"] = str(SAMPLES / d["path"])
        out.append(DependencyFinding(**d) if kind == "dependency" else Finding(**d))
    return out


def refresh() -> None:
    from audit_agent.scanners.osv_scanner import find_osv_scanner, run_osv_scanner
    from audit_agent.scanners.secret_scanner import find_gitleaks, redact_findings, run_gitleaks
    from audit_agent.scanners.semgrep_scanner_v2 import run_semgrep

    findings: list[Finding] = run_semgrep(str(SAMPLES), str(BASELINE_RULES))
    secrets: set[str] = set()
    if find_gitleaks():
        result = run_gitleaks(str(SAMPLES))
        findings += result.findings
        secrets = result.secrets
    else:
        print("warning: gitleaks not installed, secret findings not refreshed")
    redact_findings(findings, secrets)

    if find_osv_scanner():
        deps = run_osv_scanner(str(SAMPLES))
    elif FINDINGS_FILE.exists():
        print("warning: osv-scanner not installed, keeping the saved dependency findings")
        deps = [d for d in load_findings() if isinstance(d, DependencyFinding)]
    else:
        deps = []
    findings += deps

    FINDINGS_FILE.write_text(json.dumps({
        "_about": "Frozen scanner output for demo/eval/samples. Regenerate with: python -m audit_agent.eval --refresh",
        "findings": [_to_dict(f) for f in findings],
    }, indent=1), encoding="utf-8")
    print(f"wrote {len(findings)} findings to {FINDINGS_FILE}")


# ------------------------------------------------------------ scoring

def _match_labels(findings: list[Finding], labels: dict) -> tuple[dict[str, Finding], list[str]]:
    matched: dict[str, Finding] = {}
    for lab in labels["code"]:
        for f in findings:
            if (os.path.basename(f.path) == lab["file"] and f.line == lab["line"]
                    and (f.tool == "secret") == (lab["tool"] == "secret")):
                matched[lab["id"]] = f
                break
    for lab in labels["dependencies"]:
        for f in findings:
            if f.tool == "dependency" and (f.rule_id == lab["id"] or lab["id"] in getattr(f, "vuln_ids", [])):
                matched[lab["id"]] = f
                break
    every = labels["code"] + labels["dependencies"]
    missing = [lab["id"] for lab in every if lab["id"] not in matched]
    return matched, missing


def score(triaged: list[TriagedFinding], labels: dict, issues: list[str]) -> dict:
    by_finding = {id(t.finding): t for t in triaged}
    matched, missing = _match_labels([t.finding for t in triaged], labels)

    def verdict(lab_id: str) -> tuple[str, TriagedFinding | None]:
        t = by_finding.get(id(matched.get(lab_id))) if lab_id in matched else None
        if t is None:
            return "missing", None
        if t.duplicate_of:
            return "duplicate", t
        return ("false_positive" if t.is_false_positive else "real"), t

    every = labels["code"] + labels["dependencies"]
    pair_members = {lab["id"] for lab in every if lab.get("expect") == "duplicate"}
    pair_members |= {lab["of"] for lab in every if lab.get("expect") == "duplicate"}

    real_total = real_kept = fp_total = fp_caught = sev_total = sev_ok = wrong_merged = 0
    pairs_total = pairs_ok = 0
    mistakes: list[str] = []
    for lab in every:
        if lab["id"] not in matched:
            continue
        v, t = verdict(lab["id"])
        if lab["expect"] == "duplicate":
            pairs_total += 1
            partner_v, partner_t = verdict(lab["of"])
            this_key, partner_key = matched[lab["id"]].key(), matched[lab["of"]].key()
            ok = (v == "duplicate" and t.duplicate_of == partner_key and partner_v == "real") or \
                 (partner_v == "duplicate" and partner_t.duplicate_of == this_key and v == "real")
            pairs_ok += ok
            if not ok:
                mistakes.append(f"{lab['id']}: duplicate pair not merged correctly")
        elif lab["expect"] == "real":
            if lab["id"] in pair_members:
                continue                                  # judged as part of its pair
            real_total += 1
            real_kept += v == "real"
            wrong_merged += v == "duplicate"
            if v != "real":
                mistakes.append(f"{lab['id']}: real issue judged {v}")
            if v == "real" and lab.get("severity"):
                sev_total += 1
                sev_ok += t.severity in lab["severity"]
        elif lab["expect"] == "false_positive":
            fp_total += 1
            ok = bool(v == "false_positive" or (lab.get("low_ok") and v == "real" and t.severity in ("Low", "Info")))
            fp_caught += ok
            if not ok:
                mistakes.append(f"{lab['id']}: false positive judged {v}" + (f" ({t.severity})" if t else ""))

    proposed_wrong = sum("rejected duplicate" in i for i in issues)
    fallbacks = sum(t.explanation.startswith("The AI didn't return") for t in triaged)
    items = real_total + fp_total + pairs_total
    return {
        "real_kept": (real_kept, real_total),
        "fp_caught": (fp_caught, fp_total),
        "dup_merged": (pairs_ok, pairs_total),
        "wrong_merges_proposed": proposed_wrong,
        "wrong_merges_final": wrong_merged,
        "severity_ok": (sev_ok, sev_total),
        "accuracy": (real_kept + fp_caught + pairs_ok, items),
        "response_fixes": len(issues) - proposed_wrong,
        "fallback_verdicts": fallbacks,
        "mistakes": mistakes,
        "unmatched_labels": missing,
    }


# --------------------------------------------------------------- runs

def _prepared():
    findings = load_findings()
    with tempfile.TemporaryDirectory() as cache:
        old = os.environ.get("THREATFLOW_CACHE")
        os.environ["THREATFLOW_CACHE"] = cache          # no KEV/EPSS: same input for every model
        try:
            risks = enrich_findings(findings, str(SAMPLES), offline=True).llm_context()
        finally:
            if old is None:
                os.environ.pop("THREATFLOW_CACHE", None)
            else:
                os.environ["THREATFLOW_CACHE"] = old
    findings.sort(key=lambda f: (f.path, f.line, f.tool))
    return findings, risks


def run_model(spec: str, labels: dict, prompt: str = "v3", client=None) -> dict:
    findings, risks = _prepared()
    client = client or providers.make_client(spec)
    triaged: list[TriagedFinding] = []
    issues: list[str] = []
    start = time.time()
    for batch in plan_batches(findings, risks, prompt=prompt):
        result = triage_batch(client, spec, batch, risks, prompt=prompt)
        triaged += result.triaged
        issues += result.issues
    s = score(triaged, labels, issues)
    s["seconds"] = round(time.time() - start, 1)
    s["issues"] = issues
    return s


def scanner_only(labels: dict) -> dict:
    findings, _ = _prepared()
    keep = [TriagedFinding(f, _FALLBACK_SEVERITY.get(f.raw_severity.upper(), "Medium"), False, "low", "", "")
            for f in findings]
    s = score(keep, labels, [])
    s["seconds"] = 0.0
    s["issues"] = []
    return s


# ------------------------------------------------------------- output

ROWS = [
    ("Real issues kept", "real_kept"),
    ("False positives caught", "fp_caught"),
    ("Duplicates merged correctly", "dup_merged"),
    ("Wrong merges proposed by model", "wrong_merges_proposed"),
    ("Wrong merges in final result", "wrong_merges_final"),
    ("Severity agreement", "severity_ok"),
    ("Overall accuracy", "accuracy"),
    ("AI response problems fixed", "response_fixes"),
    ("Findings without a usable verdict", "fallback_verdicts"),
    ("Time (s)", "seconds"),
]


def _cell(values: list) -> str:
    if not values:
        return "-"
    if isinstance(values[0], (tuple, list)):
        hits = [v[0] for v in values]
        total = values[0][1]
        mean = statistics.mean(hits)
        pct = f" ({mean / total:.0%})" if total else ""
        spread = f" ±{statistics.pstdev(hits):.1f}" if len(hits) > 1 else ""
        return f"{mean:g}{spread}/{total}{pct}"
    mean = statistics.mean(values)
    return f"{mean:g}" + (f" ±{statistics.pstdev(values):.1f}" if len(values) > 1 else "")


def table(results: dict[str, list[dict]]) -> str:
    names = list(results)
    out = ["| Metric | " + " | ".join(names) + " |", "|---|" + "---|" * len(names)]
    for label, key in ROWS:
        out.append(f"| {label} | " + " | ".join(_cell([r[key] for r in results[n] if key in r]) for n in names) + " |")
    return "\n".join(out)


def main() -> None:
    load_dotenv()
    p = argparse.ArgumentParser(description="Score triage accuracy of one or more LLMs against labelled sample apps.")
    p.add_argument("--models", nargs="*", default=[], help="provider:model specs, e.g. groq:openai/gpt-oss-120b")
    p.add_argument("--prompts", nargs="*", default=["v3"], choices=["v3", "v2"],
                   help="prompt versions to compare (default v3; add v2 to compare with the old prompt)")
    p.add_argument("--runs", type=int, default=1, help="runs per model (models aren't fully deterministic)")
    p.add_argument("--refresh", action="store_true", help="re-scan the sample apps and rewrite findings.json")
    p.add_argument("-o", "--output", default="eval_results.md", help="where to write the results table")
    args = p.parse_args()

    if args.refresh:
        refresh()
        if not args.models:
            return
    labels = json.loads(LABELS_FILE.read_text(encoding="utf-8"))
    results: dict[str, list[dict]] = {SCANNER_ONLY: [scanner_only(labels)]}
    unmatched = results[SCANNER_ONLY][0]["unmatched_labels"]
    if unmatched:
        print(f"note: {len(unmatched)} labelled items aren't in the scanner output: {', '.join(unmatched)}")

    for spec in args.models:
        problem = providers.missing_key(spec)
        if problem:
            print(f"skipping {spec}: {problem}")
            continue
        for prompt in args.prompts:
            name = spec if len(args.prompts) == 1 else f"{spec} ({prompt})"
            for n in range(1, args.runs + 1):
                print(f"{name}: run {n}/{args.runs}...", flush=True)
                try:
                    results.setdefault(name, []).append(run_model(spec, labels, prompt=prompt))
                except Exception as e:                    # one bad model shouldn't stop the comparison
                    print(f"  failed: {e}")

    md = ["# ThreatFlow triage accuracy", "",
          f"Dataset: {len(load_findings())} scanner findings from demo/eval/samples, "
          f"{len(labels['code']) + len(labels['dependencies'])} labelled items. Runs per model: {args.runs}.", "",
          table(results), ""]
    for name, runs in results.items():
        if name == SCANNER_ONLY:
            continue
        wrong = sorted({m for r in runs for m in r.get("mistakes", [])})
        if wrong:
            md += [f"Mistakes by {name}:", ""] + [f"- {m}" for m in wrong] + [""]
        bad = [i for r in runs for i in r.get("issues", []) if "rejected duplicate" in i]
        if bad:
            md += [f"Wrong merges proposed by {name} (blocked):", ""] + [f"- {i}" for i in bad[:20]] + [""]
    text = "\n".join(md)
    print("\n" + text)
    Path(args.output).write_text(text, encoding="utf-8")
    Path(args.output).with_suffix(".json").write_text(json.dumps(results, indent=1, default=str), encoding="utf-8")
    print(f"\nSaved to {args.output}")


if __name__ == "__main__":
    sys.exit(main())
