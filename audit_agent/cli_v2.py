"""v2 command line: code + secrets + all-ecosystem dependency scanning,
risk enrichment and validated AI triage.

    python -m audit_agent.cli_v2 /path/to/repo
"""
import argparse
import os
import sys

from dotenv import load_dotenv

from audit_agent.pipeline import AuditRun
from audit_agent.report.markdown_report_v2 import build_report_v2
from audit_agent.triage import providers
from audit_agent.triage.llm_triage import DEFAULT_MODEL
from audit_agent.triage.validated_triage import DEFAULT_PROMPT

STAGE_NAMES = {
    "code": "Scanning code (Semgrep)", "secrets": "Scanning for secrets (Gitleaks)",
    "deps": "Checking dependencies", "dedupe": "Removing duplicates (rules)",
    "enrich": "Enriching risk (CVSS, KEV, EPSS, reachability, exposure)", "ai": "AI triage",
}


def main():
    load_dotenv()
    p = argparse.ArgumentParser(description="Security audit with risk prioritisation and AI triage.")
    p.add_argument("target", help="Path to the repo/folder to scan")
    p.add_argument("-o", "--output", default="audit_report.md", help="Where to write the report")
    p.add_argument("--model", default=os.environ.get("AUDIT_MODEL", DEFAULT_MODEL),
                   help="provider:model, e.g. groq:openai/gpt-oss-120b (default), gemini:<model>, "
                        "openai:<model>, openrouter:<vendor/model>, ollama:<model>")
    p.add_argument("--rules", default="smart",
                   help="smart (default), auto (community rules), baseline (built-in, offline), demo, or a Semgrep config path")
    p.add_argument("--prompt", default=DEFAULT_PROMPT, choices=["v3", "v2"],
                   help="v3 (default): knowledge-base prompt with per-category rules; v2: the older general prompt")
    p.add_argument("--no-memory", action="store_true", help="Don't reuse or save verdicts in the verdict memory")
    p.add_argument("--skip-deps", action="store_true", help="Skip dependency scanning")
    p.add_argument("--skip-secrets", action="store_true", help="Skip Gitleaks secret scanning")
    p.add_argument("--no-enrich", action="store_true", help="Skip the risk-enrichment stage")
    p.add_argument("--offline", action="store_true", help="Don't download KEV/EPSS, use cached data only")
    args = p.parse_args()

    problem = providers.missing_key(args.model)
    if problem:
        print(f"Error: {problem}", file=sys.stderr)
        sys.exit(1)

    run = AuditRun(
        args.target, rules=args.rules, deps=not args.skip_deps, secrets=not args.skip_secrets,
        enrich=not args.no_enrich, offline=args.offline, model=args.model,
        prompt=args.prompt, memory=not args.no_memory,
    )
    try:
        for event, data in run.events():
            if event == "stage":
                name = STAGE_NAMES.get(data["stage"], data["stage"])
                if data["state"] == "active":
                    print(f"{name}...")
                elif data["state"] == "done":
                    extra = f" with {data['tool']}" if data.get("tool") else ""
                    print(f"  done{extra}: {data.get('count', 0)}")
                elif data["state"] == "skipped":
                    print(f"{name}: skipped {data.get('detail', '')}".rstrip())
            elif event == "batch":
                print(f"  batch {data['n']}/{data['total']} ({data['size']} findings)")
            elif event == "validation":
                print(f"  fixed {len(data['issues'])} problem(s) in the model's response")
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

    if not run.findings:
        print("No findings. Nothing to report.")
        return

    with open(args.output, "w", encoding="utf-8") as fh:
        fh.write(build_report_v2(run, args.target))
    s = run.summary()
    print(f"\n{s['raw']} raw findings -> {s['real']} real issues "
          + (", ".join(f"{k}: {v}" for k, v in s["by_priority"].items()) if s["by_priority"] else ""))
    print(f"Report written to {args.output}")


if __name__ == "__main__":
    main()
