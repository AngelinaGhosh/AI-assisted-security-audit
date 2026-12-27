"""Choosing which Semgrep rules to run.

Earlier, the web UI applied the demo rules (written only for the demo app)
to every target, so scans of other projects found no application-code
issues. Rule sets now:

  smart     default. Demo rules for the demo app; for anything else the
            Semgrep community rules, falling back to the built-in
            baseline rules if the registry can't be reached.
  auto      Semgrep community rules (registry), with the same fallback
  baseline  ThreatFlow's built-in offline rules (audit_agent/rules/baseline.yaml)
  demo      the demo app's rules
  <path>    any Semgrep config file or registry pack, used as given
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASELINE_RULES = ROOT / "audit_agent" / "rules" / "baseline.yaml"
DEMO_RULES = ROOT / "demo" / "rules.yaml"
DEMO_TARGET = ROOT / "demo" / "target"

LABELS = {
    "smart": "automatic",
    "auto": "Semgrep community rules",
    "baseline": "ThreatFlow baseline rules (offline)",
    "demo": "demo rules",
}


def _is_demo_target(target: str | Path) -> bool:
    try:
        return Path(target).resolve() == DEMO_TARGET.resolve()
    except OSError:
        return False


def resolve_rules(choice: str, target: str | Path) -> tuple[str, bool]:
    """Return (semgrep_config, fallback_allowed).

    fallback_allowed means: if this config fails (registry unreachable),
    rerun with the baseline rules instead of failing the scan."""
    choice = (choice or "smart").strip()
    if choice == "smart":
        return (str(DEMO_RULES), False) if _is_demo_target(target) else ("auto", True)
    if choice == "auto":
        return "auto", True
    if choice == "baseline":
        return str(BASELINE_RULES), False
    if choice == "demo":
        return str(DEMO_RULES), False
    return choice, False


def describe(config: str) -> str:
    if config == "auto":
        return LABELS["auto"]
    try:
        p = Path(config).resolve()
    except OSError:
        return config
    if p == BASELINE_RULES.resolve():
        return LABELS["baseline"]
    if p == DEMO_RULES.resolve():
        return LABELS["demo"]
    return config
