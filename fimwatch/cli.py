"""fimwatch CLI: `init` writes a signed baseline, `check` compares the tree with it."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .baseline import BaselineError, load_baseline, save_baseline
from .diff import RANK, SEVERITIES, Policy, compare, summary
from .scan import scan_tree


def _key(args) -> bytes:
    key = os.environ.get(args.key_env, "")
    if not key:
        raise BaselineError(f"set the signing key in ${args.key_env}")
    return key.encode()


def _policy(args) -> Policy:
    p = Policy.from_file(args.policy) if args.policy else Policy()
    p.ignore = list(p.ignore) + list(args.ignore or [])
    return p


def cmd_init(args) -> int:
    pol = _policy(args)
    recs = scan_tree(args.root, pol.ignore)
    save_baseline(args.baseline, args.root, recs, _key(args), pol.ignore)
    files = sum(r.kind == "file" for r in recs.values())
    print(f"baseline written: {len(recs)} entries ({files} files) -> {args.baseline}")
    return 0


def cmd_check(args) -> int:
    pol = _policy(args)
    base = load_baseline(args.baseline, _key(args))
    pol.ignore = sorted(set(pol.ignore) | set(base.ignore))
    current = scan_tree(args.root, pol.ignore)
    changes = compare(base.records, current, pol)
    counts = summary(changes)
    if args.format == "json":
        out = json.dumps({"root": str(args.root), "baseline_created": base.created, "summary": counts,
                          "changes": [c.to_dict() for c in changes]}, indent=2)
    else:
        lines = [f"[{c.severity.upper():8}] {c.kind:8} {c.path}: {c.detail}"
                 + (f" ({'; '.join(c.reasons)})" if c.reasons else "") for c in changes]
        lines.append(f"{len(changes)} change(s): " + ", ".join(f"{k} {v}" for k, v in counts.items() if v)
                     if changes else "no changes since baseline " + base.created)
        out = "\n".join(lines)
    if args.output:
        Path(args.output).write_text(out + "\n")
    else:
        print(out)
    if args.update and not any(RANK[c.severity] <= RANK["high"] for c in changes):
        save_baseline(args.baseline, args.root, current, _key(args), pol.ignore)
        print("baseline updated (no critical or high changes)", file=sys.stderr)
    threshold = RANK[args.fail_on]
    return 1 if any(RANK[c.severity] <= threshold for c in changes) else 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="fimwatch", description=__doc__)
    ap.add_argument("--key-env", default="FIMWATCH_KEY", help="environment variable holding the HMAC key")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, fn in (("init", cmd_init), ("check", cmd_check)):
        p = sub.add_parser(name)
        p.add_argument("root")
        p.add_argument("--baseline", required=True)
        p.add_argument("--policy", help="JSON policy with critical/high/ignore/expected globs")
        p.add_argument("--ignore", action="append", help="extra ignore glob (repeatable)")
        p.set_defaults(fn=fn)
        if name == "check":
            p.add_argument("--format", choices=["text", "json"], default="text")
            p.add_argument("-o", "--output")
            p.add_argument("--fail-on", choices=SEVERITIES, default="high")
            p.add_argument("--update", action="store_true",
                           help="accept the new state as baseline when nothing is high or critical")
    args = ap.parse_args(argv)
    try:
        return args.fn(args)
    except (BaselineError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
