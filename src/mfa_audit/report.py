"""Render audit results as text, JSON, CSV, Markdown or a self-contained HTML page."""

from __future__ import annotations

import csv
import io
import json
from collections import Counter

from . import __version__
from . import checks as ck
from . import coverage as cv
from .model import Tenant


def build(t: Tenant, findings: list[ck.Finding] | None = None) -> dict:
    findings = ck.run(t) if findings is None else findings
    cov = cv.compute(t)
    enabled = [u for u in t.users if t.users[u].enabled]
    counts = Counter(f.severity for f in findings)
    per_check = Counter(f.check for f in findings)
    return {
        "tool": "mfa-audit",
        "version": __version__,
        "as_of": t.settings.as_of.isoformat(),
        "settings": {"stale_days": t.settings.stale_days, "bg_recent_days": t.settings.bg_recent_days},
        "tenant": {
            "users": len(t.users),
            "enabled": len(enabled),
            "admins": sum(t.is_admin(u) for u in enabled),
            "guests": sum(t.users[u].is_guest for u in enabled),
            "service_accounts": sum(t.is_service(u) for u in enabled),
            "break_glass": sum(t.is_break_glass(u) for u in enabled),
            "policies": len(t.policies),
            "enforced_policies": sum(cv.state(p) == "enabled" for p in t.policies),
        },
        "coverage": {
            **cv.summary(cov),
            "users": [
                {"user": c.user, "status": c.status, "by": c.by, "reasons": c.reasons,
                 "report_only_would_cover": c.report_only_would_cover,
                 "admin": t.is_admin(c.user)}
                for c in cov.values()
            ],
        },
        "severity_counts": {s: counts.get(s, 0) for s in ck.SEVERITIES},
        "checks": [
            {"id": c.id, "title": c.title, "severity": c.severity, "explanation": c.explanation,
             "fix": c.fix, "findings": per_check.get(c.id, 0)}
            for c in ck.CHECKS.values()
        ],
        "findings": [f.to_dict() for f in findings],
        "warnings": list(t.warnings),
    }


def to_json(rep: dict) -> str:
    return json.dumps(rep, indent=2) + "\n"


def to_csv(rep: dict) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["check", "severity", "subject", "title", "message", "fix"])
    for f in rep["findings"]:
        w.writerow([f["check"], f["severity"], f["subject"], f["title"], f["message"], f["fix"]])
    return buf.getvalue()


def coverage_csv(rep: dict) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["user", "status", "admin", "covered_by", "reasons", "report_only_would_cover"])
    for u in rep["coverage"]["users"]:
        w.writerow([u["user"], u["status"], str(u["admin"]).lower(), ";".join(u["by"]),
                    " | ".join(u["reasons"]), str(u["report_only_would_cover"]).lower()])
    return buf.getvalue()


def to_text(rep: dict) -> str:
    c, tn = rep["coverage"], rep["tenant"]
    out = [
        f"mfa-audit {rep['version']}  as of {rep['as_of']}",
        f"users {tn['users']} (enabled {tn['enabled']}, admins {tn['admins']}, guests {tn['guests']}, "
        f"service {tn['service_accounts']}, break-glass {tn['break_glass']}); policies {tn['policies']} "
        f"({tn['enforced_policies']} enforced)",
        f"MFA coverage: {c['covered']} covered, {c['uncovered']} uncovered, {c['expected']} break-glass "
        f"excluded as expected ({c['percent']}% of non-break-glass enabled users)",
        "findings: " + ", ".join(f"{k} {v}" for k, v in rep["severity_counts"].items() if v) if rep["findings"]
        else "findings: none",
        "",
    ]
    for f in rep["findings"]:
        out.append(f"[{f['severity'].upper():<8}] {f['check']} {f['subject']}: {f['message']}")
    for w in rep["warnings"]:
        out.append(f"warning: {w}")
    return "\n".join(out) + "\n"


def coverage_text(rep: dict) -> str:
    c = rep["coverage"]
    out = [f"MFA coverage {c['percent']}%: {c['covered']} covered, {c['uncovered']} uncovered, "
           f"{c['expected']} break-glass (expected), {c['disabled']} disabled", ""]
    for u in c["users"]:
        if u["status"] in ("uncovered", "expected"):
            tag = " [admin]" if u["admin"] else ""
            ro = " (a report-only policy would cover)" if u["report_only_would_cover"] else ""
            out.append(f"{u['status']:<9} {u['user']}{tag}{ro}")
            out += [f"    - {r}" for r in u["reasons"]]
    return "\n".join(out) + "\n"


def _md_cell(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def to_markdown(rep: dict) -> str:
    c, tn = rep["coverage"], rep["tenant"]
    out = [
        "# MFA audit report", "",
        f"As of {rep['as_of']}. {tn['enabled']} enabled users, {tn['admins']} admins, "
        f"{tn['policies']} conditional-access policies ({tn['enforced_policies']} enforced).", "",
        f"**MFA coverage:** {c['percent']}% ({c['covered']} covered, {c['uncovered']} uncovered, "
        f"{c['expected']} break-glass excluded as expected).", "",
        "## Findings by check", "",
        "| Check | Severity | Title | Findings |", "|---|---|---|---|",
    ]
    out += [f"| {k['id']} | {k['severity']} | {_md_cell(k['title'])} | {k['findings']} |" for k in rep["checks"]]
    out += ["", "## Findings", ""]
    if rep["findings"]:
        out += ["| Severity | Check | Subject | Detail |", "|---|---|---|---|"]
        out += [f"| {f['severity']} | {f['check']} | {_md_cell(f['subject'])} | {_md_cell(f['message'])} |"
                for f in rep["findings"]]
    else:
        out.append("No findings.")
    return "\n".join(out) + "\n"


def to_html(rep: dict, title: str = "MFA Audit Report") -> str:
    from .html import TEMPLATE

    data = json.dumps(rep, separators=(",", ":")).replace("</", "<\\/")
    return TEMPLATE.replace("__TITLE__", title).replace("__DATA__", data)


RENDER = {"text": to_text, "json": to_json, "csv": to_csv, "md": to_markdown, "html": to_html}
