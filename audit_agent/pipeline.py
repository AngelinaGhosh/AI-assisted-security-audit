"""The v2 audit pipeline, shared by cli_v2.py and web/app_v2.py.

    Semgrep (code) --+
    Gitleaks (secrets) --+--> raw findings --> mask secrets --> duplicate removal (rules, no AI)
    OSV-Scanner (deps) --+                                         |
                                                          risk enrichment
                                               (CVSS, KEV, EPSS, reachability, exposure)
                                                                   |
                                                    verdict memory (already judged?)
                                                                   |
                                          validated LLM triage (knowledge-base prompt)
                                                                   |
                                                         prioritised report

`AuditRun.events()` yields (event_name, data) tuples as each step
finishes, so the web UI can stream them. After it finishes, the results
are on the AuditRun object for the CLI's report.
"""
import os
from collections.abc import Callable, Iterator
from pathlib import Path

from audit_agent.enrichment import EnrichmentResult, enrich_findings
from audit_agent.knowledge import kb
from audit_agent.models import Finding, TriagedFinding, dedupe_exact
from audit_agent.models_ext import DependencyFinding
from audit_agent.scanners.osv_scanner import scan_dependencies
from audit_agent.scanners.rules import BASELINE_RULES, describe, resolve_rules
from audit_agent.scanners.secret_scanner import find_gitleaks, redact_findings, run_gitleaks
from audit_agent.scanners.semgrep_scanner_v2 import run_semgrep
from audit_agent.triage.dedup_rules import norm_path
from audit_agent.triage.llm_triage import DEFAULT_MODEL
from audit_agent.triage.validated_triage import DEFAULT_PROMPT, BatchResult, plan_batches, triage_batches_validated

Event = tuple[str, dict]
TriageFn = Callable[..., Iterator[BatchResult]]

PRIORITY_ORDER = ["P1", "P2", "P3", "P4"]
_TOOL_PREFERENCE = {"secret": 0, "semgrep": 1, "dependency": 2}   # which copy to keep when merging


def same_place_duplicates(findings: list[Finding]) -> tuple[list[Finding], list[tuple[Finding, Finding]]]:
    """Merge code/secret findings that are the same issue at the same place:
    same file, same line and same vulnerability category (e.g. Gitleaks and
    a Semgrep 'hardcoded secret' rule on one line, or two Semgrep rules
    flagging the same SQL injection). Dependency findings are never merged
    here; OSV already groups aliases of one vulnerability."""
    keep: dict[tuple, Finding] = {}
    dups: list[tuple[Finding, Finding]] = []
    ordered = sorted(findings, key=lambda f: _TOOL_PREFERENCE.get(f.tool, 3))
    for f in ordered:
        if f.tool == "dependency" or not f.line:
            continue
        k = (norm_path(f.path), f.line, kb.classify(f))
        if k in keep:
            dups.append((f, keep[k]))
        else:
            keep[k] = f
    dropped = {id(d) for d, _ in dups}
    return [f for f in findings if id(f) not in dropped], dups


class AuditRun:
    def __init__(
        self,
        root: str | Path,
        rules: str = "smart",
        deps: bool = True,
        secrets: bool = True,
        enrich: bool = True,
        offline: bool = False,
        model: str = DEFAULT_MODEL,
        triage_fn: TriageFn = triage_batches_validated,
        prompt: str = DEFAULT_PROMPT,
        memory: bool = True,
        memory_path: str | Path | None = None,
    ):
        self.root = Path(root).resolve()
        self.rules, self.deps, self.secrets, self.enrich = rules, deps, secrets, enrich
        self.offline, self.model, self.triage_fn = offline, model, triage_fn
        self.prompt, self.use_memory, self.memory_path = prompt, memory, memory_path

        # results, filled in as the run goes
        self.findings: list[Finding] = []
        self.exact_dups: list[tuple[Finding, Finding]] = []
        self.place_dups: list[tuple[Finding, Finding]] = []
        self.enrichment: EnrichmentResult | None = None
        self.triaged: list[TriagedFinding] = []
        self.validation_issues: list[str] = []
        self.notes: list[str] = []
        self.rules_used = ""
        self.from_memory = 0
        self.remembered = 0
        self._verdicts: list[dict] = []

    # ------------------------------------------------------------ events

    def events(self) -> Iterator[Event]:
        root = str(self.root)

        # 1. code
        yield "stage", {"stage": "code", "state": "active"}
        config, can_fall_back = resolve_rules(self.rules, self.root)
        if config == "auto" and self.offline:
            config = str(BASELINE_RULES)
        try:
            code = run_semgrep(root, config=config)
        except RuntimeError as e:
            if not can_fall_back:
                raise
            # registry unreachable (offline, firewall, proxy): use the bundled rules
            self.notes.append(f"Code: Semgrep community rules unavailable ({str(e)[:120]}), used the built-in baseline rules")
            config = str(BASELINE_RULES)
            code = run_semgrep(root, config=config)
        self.rules_used = describe(config)
        self.notes.append(f"Code: scanned with {self.rules_used}")
        self.findings += code
        yield "stage", {"stage": "code", "state": "done", "count": len(code), "rules": self.rules_used}

        # 2. secrets
        secret_values: set[str] = set()
        if not self.secrets:
            yield "stage", {"stage": "secrets", "state": "skipped"}
        elif not find_gitleaks():
            self.notes.append("Secrets: gitleaks not installed, secret scan skipped (run: python -m audit_agent.tools_setup)")
            yield "stage", {"stage": "secrets", "state": "skipped", "detail": "gitleaks not installed"}
        else:
            yield "stage", {"stage": "secrets", "state": "active"}
            result = run_gitleaks(root)
            secret_values = result.secrets
            self.findings += result.findings
            yield "stage", {"stage": "secrets", "state": "done", "count": len(result.findings)}

        # 3. dependencies
        if self.deps:
            yield "stage", {"stage": "deps", "state": "active"}
            dep_findings, tool = scan_dependencies(root)
            self.notes.append(f"Dependencies: scanned with {tool}")
            self.findings += dep_findings
            yield "stage", {"stage": "deps", "state": "done", "count": len(dep_findings), "tool": tool}
        else:
            yield "stage", {"stage": "deps", "state": "skipped"}

        # never let a real secret value travel any further than this point
        redact_findings(self.findings, secret_values)

        index_of = {id(f): i for i, f in enumerate(self.findings)}
        yield "raw", {"findings": [self._raw_dict(f, i) for i, f in enumerate(self.findings)]}
        if not self.findings:
            yield "summary", self.summary()
            return

        # 4. duplicates decided by rules (free, deterministic, no AI)
        yield "stage", {"stage": "dedupe", "state": "active"}
        unique, self.exact_dups = dedupe_exact(self.findings)
        unique, self.place_dups = same_place_duplicates(unique)
        for dup, original in self.exact_dups:
            yield self._verdict({
                "index": index_of[id(dup)], "by": "rule", "verdict": "duplicate", "severity": None,
                "confidence": "high", "explanation": "Exact repeat of another finding (same rule, file, line and message).",
                "fix": "", "duplicate_of": index_of[id(original)],
            })
        for dup, original in self.place_dups:
            yield self._verdict({
                "index": index_of[id(dup)], "by": "rule", "verdict": "duplicate", "severity": None,
                "confidence": "high",
                "explanation": f"Same {kb.classify(dup)} issue on the same line, reported by {original.tool} too.",
                "fix": "", "duplicate_of": index_of[id(original)],
            })
        yield "stage", {"stage": "dedupe", "state": "done", "count": len(self.exact_dups) + len(self.place_dups)}

        # 5. risk enrichment
        risks_for_llm = None
        if self.enrich:
            yield "stage", {"stage": "enrich", "state": "active"}
            self.enrichment = enrich_findings(unique, root, offline=self.offline)
            self.notes += self.enrichment.notes
            for f in unique:
                yield "risk", {"index": index_of[id(f)], **self.enrichment.for_finding(f).to_dict()}
            yield "stage", {"stage": "enrich", "state": "done", "count": len(unique), "notes": self.enrichment.notes}
            risks_for_llm = self.enrichment.llm_context()
        else:
            yield "stage", {"stage": "enrich", "state": "skipped"}

        # 6. AI triage. Sort by location so related findings land in the
        # same batch. Findings already judged before come from memory.
        unique.sort(key=lambda f: (f.path, f.line, f.tool))
        yield "stage", {"stage": "ai", "state": "active"}
        key_to_index = {f.key(): index_of[id(f)] for f in reversed(unique)}
        store = self._open_memory()
        try:
            to_ask: list[Finding] = []
            for f in unique:
                t = store.recall(f) if store else None
                if t is None:
                    to_ask.append(f)
                    continue
                self.from_memory += 1
                self.triaged.append(t)
                yield self._verdict({**self._ai_verdict(t, index_of[id(f)], key_to_index), "by": "memory"})
            if self.from_memory:
                self.notes.append(f"Memory: {self.from_memory} verdicts reused from earlier scans")

            planned = plan_batches(to_ask, risks_for_llm, prompt=self.prompt)
            for n, batch in enumerate(planned, 1):
                yield "batch", {"n": n, "total": len(planned), "size": len(batch)}
                result = next(self.triage_fn(batch, model=self.model, risks=risks_for_llm, prompt=self.prompt))
                if result.issues:
                    self.validation_issues += result.issues
                    yield "validation", {"batch": n, "issues": result.issues}
                for t in result.triaged:
                    self.triaged.append(t)
                    if store and store.remember(t, self.model, self.prompt):
                        self.remembered += 1
                    yield self._verdict(self._ai_verdict(t, index_of[id(t.finding)], key_to_index))
        finally:
            if store:
                store.close()
        yield "stage", {"stage": "ai", "state": "done", "count": len(unique), "from_memory": self.from_memory}

        yield "summary", self.summary()

    # ----------------------------------------------------------- helpers

    def _open_memory(self):
        if not self.use_memory:
            return None
        try:
            from audit_agent.memory import VerdictStore
            return VerdictStore(self.memory_path)
        except Exception as e:   # memory is an optimisation; never fail a scan over it
            self.notes.append(f"Memory: unavailable ({type(e).__name__}), every finding sent to the AI")
            return None

    def _verdict(self, data: dict) -> Event:
        self._verdicts.append(data)
        return "verdict", data

    def _rel(self, path: str) -> str:
        try:
            return os.path.relpath(os.path.abspath(path), self.root)
        except ValueError:
            return path

    def _raw_dict(self, f: Finding, idx: int) -> dict:
        d = {
            "index": idx,
            "tool": f.tool,
            "rule": f.rule_id.split(".")[-1] if f.tool in ("semgrep", "secret") else f.rule_id,
            "category": kb.classify(f),
            "path": self._rel(f.path),
            "line": f.line,
            "message": f.message,
            "raw_severity": f.raw_severity,
            "snippet": f.snippet,
        }
        if isinstance(f, DependencyFinding):
            d.update(package=f.package, version=f.version, ecosystem=f.ecosystem,
                     vuln_ids=f.vuln_ids, fixed_versions=f.fixed_versions)
        return d

    def _ai_verdict(self, t: TriagedFinding, idx: int, key_to_index: dict[str, int]) -> dict:
        verdict = "duplicate" if t.duplicate_of else "false_positive" if t.is_false_positive else "real"
        return {
            "index": idx, "by": "ai", "verdict": verdict, "severity": t.severity,
            "confidence": t.confidence, "explanation": t.explanation, "fix": t.fix_suggestion,
            "duplicate_of": key_to_index.get(t.duplicate_of) if t.duplicate_of else None,
        }

    def risk_of(self, f: Finding):
        return self.enrichment.for_finding(f) if self.enrichment else None

    def real_findings(self) -> list[TriagedFinding]:
        """Real issues, highest risk first."""
        real = [t for t in self.triaged if not t.is_false_positive and not t.duplicate_of]
        sev_rank = {s: i for i, s in enumerate(["Critical", "High", "Medium", "Low", "Info"])}
        return sorted(real, key=lambda t: (-(self.risk_of(t.finding).score if self.risk_of(t.finding) else 0),
                                           sev_rank.get(t.severity, 5)))

    def summary(self) -> dict:
        real = [v for v in self._verdicts if v["verdict"] == "real"]
        by_severity: dict[str, int] = {}
        for v in real:
            by_severity[v["severity"]] = by_severity.get(v["severity"], 0) + 1
        by_priority = {p: 0 for p in PRIORITY_ORDER}
        for t in self.real_findings():
            r = self.risk_of(t.finding)
            if r:
                by_priority[r.priority] += 1
        return {
            "raw": len(self.findings),
            "real": len(real),
            "exact_duplicates": sum(v["by"] == "rule" for v in self._verdicts),
            "ai_duplicates": sum(v["by"] in ("ai", "memory") and v["verdict"] == "duplicate" for v in self._verdicts),
            "false_positives": sum(v["verdict"] == "false_positive" for v in self._verdicts),
            "from_memory": self.from_memory,
            "by_severity": by_severity,
            "by_priority": by_priority if self.enrichment else {},
            "validation_issues": len(self.validation_issues),
            "rules": self.rules_used,
            "prompt": self.prompt,
            "notes": self.notes,
        }
