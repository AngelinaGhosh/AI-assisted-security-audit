"""Manage the verdict memory.

    python -m audit_agent.memory list [--category sql-injection] [--source reviewed]
    python -m audit_agent.memory show <fingerprint>
    python -m audit_agent.memory mark <fingerprint> real [--severity High] [--note "why"]
    python -m audit_agent.memory mark <fingerprint> false-positive [--note "why"]
    python -m audit_agent.memory forget <fingerprint>
    python -m audit_agent.memory clear [--ai-only]
    python -m audit_agent.memory stats

A fingerprint can be shortened to its first few characters, as `list`
shows it. A person's verdict ("mark") always wins over the AI's.
"""
import argparse
import collections
import json
import sys

from audit_agent.memory.verdict_store import VerdictStore


def main() -> None:
    p = argparse.ArgumentParser(description="Manage ThreatFlow's verdict memory.")
    sub = p.add_subparsers(dest="cmd", required=True)
    ls = sub.add_parser("list")
    ls.add_argument("--category")
    ls.add_argument("--source", choices=["ai", "reviewed"])
    sh = sub.add_parser("show")
    sh.add_argument("fingerprint")
    mk = sub.add_parser("mark")
    mk.add_argument("fingerprint")
    mk.add_argument("verdict", choices=["real", "false-positive"])
    mk.add_argument("--severity", choices=["Critical", "High", "Medium", "Low", "Info"])
    mk.add_argument("--note", default="")
    fg = sub.add_parser("forget")
    fg.add_argument("fingerprint")
    cl = sub.add_parser("clear")
    cl.add_argument("--ai-only", action="store_true", help="keep verdicts a person reviewed")
    sub.add_parser("stats")
    args = p.parse_args()

    store = VerdictStore()
    try:
        if args.cmd == "list":
            docs = store.all()
            if args.category:
                docs = [d for d in docs if d["category"] == args.category]
            if args.source:
                docs = [d for d in docs if d["source"] == args.source]
            for d in sorted(docs, key=lambda d: (d["category"], d["path"], d["line"])):
                v = d["verdict"]
                verdict = "false positive" if v["is_false_positive"] else v["severity"]
                print(f"{d['fingerprint'][:10]}  {d['source']:8}  {d['category']:18}  {verdict:14}  "
                      f"{d['path'].split('/')[-1]}:{d['line']}  hits={d.get('hits', 0)}")
            print(f"\n{len(docs)} verdicts in {store.path}")
        elif args.cmd == "show":
            docs = [d for d in store.all() if d["fingerprint"].startswith(args.fingerprint)]
            print(json.dumps(docs, indent=1, ensure_ascii=False) if docs else "not found")
        elif args.cmd == "mark":
            n = store.mark(args.fingerprint, real=args.verdict == "real", severity=args.severity, note=args.note)
            print(f"marked {n} verdict(s) as reviewed: {args.verdict}")
        elif args.cmd == "forget":
            print(f"forgot {store.forget(args.fingerprint)} verdict(s)")
        elif args.cmd == "clear":
            print(f"removed {store.clear(only_ai=args.ai_only)} verdict(s)")
        elif args.cmd == "stats":
            docs = store.all()
            by_cat = collections.Counter(d["category"] for d in docs)
            by_src = collections.Counter(d["source"] for d in docs)
            print(f"{len(docs)} verdicts, {sum(d.get('hits', 0) for d in docs)} reuses, stored in {store.path}")
            print("by source:", dict(by_src))
            print("by category:", dict(by_cat.most_common()))
    finally:
        store.close()


if __name__ == "__main__":
    sys.exit(main())
