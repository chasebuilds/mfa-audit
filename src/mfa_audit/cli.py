"""Command line: audit, coverage, checks, eval, demo."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, report
from . import checks as ck
from .evaluate import evaluate, render
from .loader import load_tenant, write_tenant
from .profiles import BUILTIN
from .synth import DEMO_PLANTS, generate


def _emit(text: str, out: str | None) -> None:
    if out:
        Path(out).parent.mkdir(parents=True, exist_ok=True)
        Path(out).write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {out}", file=sys.stderr)
    else:
        sys.stdout.write(text)


def _load(a):
    return load_tenant(a.tenant, a.profile, as_of=a.as_of, stale_days=a.stale_days,
                       bg_recent_days=a.bg_recent_days)


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("tenant", help="folder with users.csv|json and the other export files")
    p.add_argument("--profile", help=f"column profile: {', '.join(BUILTIN)} or a JSON file")
    p.add_argument("--as-of", help="audit date YYYY-MM-DD (default: tenant.json or today)")
    p.add_argument("--stale-days", type=int, help="days without sign-in before an account is stale (90)")
    p.add_argument("--bg-recent-days", type=int, help="break-glass sign-in within this many days is flagged (7)")
    p.add_argument("-o", "--output", help="write to this file instead of stdout")


def cmd_audit(a) -> int:
    t = _load(a)
    only = set(a.only.split(",")) if a.only else None
    if only and only - set(ck.CHECKS):
        raise SystemExit(f"unknown check id(s): {', '.join(sorted(only - set(ck.CHECKS)))}")
    rep = report.build(t, ck.run(t, only))
    _emit(report.RENDER[a.format](rep), a.output)
    if a.fail_on:
        worst = ck.SEVERITIES.index(a.fail_on)
        if any(ck.SEVERITIES.index(f["severity"]) <= worst for f in rep["findings"]):
            return 2
    return 0


def cmd_coverage(a) -> int:
    rep = report.build(_load(a), [])
    fmt = {"text": report.coverage_text, "csv": report.coverage_csv,
           "json": lambda r: json.dumps(r["coverage"], indent=2) + "\n"}[a.format]
    _emit(fmt(rep), a.output)
    return 0


def cmd_checks(a) -> int:
    cs = list(ck.CHECKS.values())
    if a.format == "json":
        text = json.dumps([c.__dict__ for c in cs], indent=2) + "\n"
    elif a.format == "md":
        text = "| ID | Severity | Check | Fix |\n|---|---|---|---|\n" + "".join(
            f"| {c.id} | {c.severity} | **{c.title}**. {c.explanation} | {c.fix} |\n" for c in cs)
    else:
        text = "".join(f"{c.id:<7} {c.severity:<8} {c.title}\n" for c in cs)
    _emit(text, a.output)
    return 0


def cmd_eval(a) -> int:
    res = evaluate(a.tenants, a.seed, roundtrip=not a.no_roundtrip)
    text = json.dumps(res.to_dict(), indent=2) + "\n" if a.format == "json" else render(res, a.format)
    _emit(text, a.output)
    perfect = (not res.hard_negative_hits and all(k["as_documented"] for k in res.known_limits)
               and all(s.fp == 0 and s.fn == 0 for s in res.scores.values()))
    return 0 if perfect or not a.strict else 1


def cmd_demo(a) -> int:
    out = Path(a.out)
    s = generate(a.seed, None if a.random else list(DEMO_PLANTS))
    write_tenant(s.tenant, out / "tenant", a.profile)
    t = load_tenant(out / "tenant")
    rep = report.build(t)
    (out / "report.html").write_text(report.to_html(rep), encoding="utf-8", newline="\n")
    (out / "report.md").write_text(report.to_markdown(rep), encoding="utf-8", newline="\n")
    (out / "findings.json").write_text(report.to_json(rep), encoding="utf-8", newline="\n")
    print(f"synthetic tenant ({a.profile} profile, seed {a.seed}, plants: {', '.join(s.planted) or 'none'})")
    print(f"  {out / 'tenant'}")
    print(f"  {out / 'report.html'}  {len(rep['findings'])} findings, coverage {rep['coverage']['percent']}%")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mfa-audit",
        description="Offline MFA and conditional-access auditor for identity provider exports. "
        "Reads files only; never connects to a tenant.",
    )
    p.add_argument("--version", action="version", version=f"mfa-audit {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("audit", help="run every check and report findings")
    _common(a)
    a.add_argument("-f", "--format", choices=sorted(report.RENDER), default="text")
    a.add_argument("--only", help="comma-separated check ids to run")
    a.add_argument("--fail-on", choices=ck.SEVERITIES, help="exit 2 if any finding is at least this severe")
    a.set_defaults(fn=cmd_audit)

    c = sub.add_parser("coverage", help="per-user conditional-access MFA coverage")
    _common(c)
    c.add_argument("-f", "--format", choices=["text", "json", "csv"], default="text")
    c.set_defaults(fn=cmd_coverage)

    k = sub.add_parser("checks", help="list the checks")
    k.add_argument("-f", "--format", choices=["text", "json", "md"], default="text")
    k.add_argument("-o", "--output")
    k.set_defaults(fn=cmd_checks)

    e = sub.add_parser("eval", help="seeded precision/recall on synthetic tenants")
    e.add_argument("--tenants", type=int, default=30)
    e.add_argument("--seed", type=int, default=1)
    e.add_argument("--no-roundtrip", action="store_true", help="skip writing and re-reading each tenant")
    e.add_argument("--strict", action="store_true", help="exit 1 on any FP/FN, hard-negative hit or known-limit drift")
    e.add_argument("-f", "--format", choices=["text", "md", "json"], default="text")
    e.add_argument("-o", "--output")
    e.set_defaults(fn=cmd_eval)

    d = sub.add_parser("demo", help="write a synthetic tenant and its reports")
    d.add_argument("out", nargs="?", default="mfa-audit-demo")
    d.add_argument("--seed", type=int, default=7)
    d.add_argument("--profile", choices=sorted(BUILTIN), default="entra-like")
    d.add_argument("--random", action="store_true", help="random plants instead of the fixed demo scenario")
    d.set_defaults(fn=cmd_demo)
    return p


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    try:
        return a.fn(a)
    except (FileNotFoundError, ValueError) as exc:
        print(f"mfa-audit: error: {exc}", file=sys.stderr)
        return 1
