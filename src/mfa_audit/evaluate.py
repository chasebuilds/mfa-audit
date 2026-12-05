"""Seeded evaluation: planted issues, hard negatives, documented known limits."""

from __future__ import annotations

import tempfile
from dataclasses import dataclass, field
from datetime import timedelta

from . import checks
from .loader import load_tenant, write_tenant
from .model import RoleAssignment, SignIn, User
from .synth import AS_OF, Synth, baseline, generate

PROFILES = ("generic", "okta-like", "entra-like")


@dataclass
class CheckScore:
    check: str
    tp: int = 0
    fp: int = 0
    fn: int = 0

    @property
    def precision(self) -> float | None:
        return None if self.tp + self.fp == 0 else self.tp / (self.tp + self.fp)

    @property
    def recall(self) -> float | None:
        return None if self.tp + self.fn == 0 else self.tp / (self.tp + self.fn)


@dataclass
class EvalResult:
    tenants: int
    scores: dict[str, CheckScore]
    hard_negatives: int = 0
    hard_negative_hits: list[tuple[str, str]] = field(default_factory=list)
    known_limits: list[dict] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "tenants": self.tenants,
            "checks": [
                {"check": s.check, "tp": s.tp, "fp": s.fp, "fn": s.fn,
                 "precision": s.precision, "recall": s.recall}
                for s in self.scores.values()
            ],
            "hard_negatives": self.hard_negatives,
            "hard_negative_hits": [list(h) for h in self.hard_negative_hits],
            "known_limits": self.known_limits,
            "errors": self.errors,
        }


def _roundtrip(s: Synth, profile: str):
    with tempfile.TemporaryDirectory(prefix="mfa-audit-eval-") as d:
        write_tenant(s.tenant, d, profile)
        return load_tenant(d)


# ---- known-limit cases ---------------------------------------------------
def _kl_unlabeled_service():
    s = baseline(101)
    t = s.tenant
    uid = "batch-runner@" + next(iter(t.users)).split("@")[1]
    t.users[uid] = User(uid, "batch runner", created=AS_OF - timedelta(days=400))
    t.signins[uid] = SignIn(AS_OF - timedelta(days=2), AS_OF - timedelta(days=2))
    t.methods[uid] = set()
    return t, uid, {("SVC001", uid): False, ("MFA001", uid): True}


def _kl_location_exclusion():
    s = baseline(102)
    t = s.tenant
    t.policies[0]["conditions"] = {"locations": {"include": ["All"], "exclude": ["trusted-office"]}}
    return t, "tenant", {("CA001", "tenant"): True}


def _kl_custom_strength():
    s = baseline(103)
    t = s.tenant
    t.policies[0]["grant"]["controls"] = ["authentication_strength:tier0-keys"]
    return t, "tenant", {("CA001", "tenant"): True}


def _kl_unlabeled_break_glass():
    s = baseline(104)
    t = s.tenant
    b = s.bg[1]
    t.users[b].tags = frozenset()
    return t, b, {("BG001", "tenant"): True, ("CA002", b): True}


def _kl_eligible_admin():
    s = baseline(105)
    t = s.tenant
    t.policies[0]["state"] = "report_only"
    uid = s.eligible_admin
    assert t.roles[uid] == [RoleAssignment(t.roles[uid][0].role, "eligible")]
    return t, uid, {("CA002", uid): True}


KNOWN_LIMITS = [
    ("KL1", "Service account with no label and no naming match",
     "Detected only by account_type or svc-/shared- names. An unlabeled one with interactive "
     "sign-ins is treated as a person: SVC001 is missed and MFA001 fires instead.",
     _kl_unlabeled_service),
    ("KL2", "MFA policy that exempts a trusted location",
     "Any location, platform, client-app or risk condition makes a policy count as not "
     "covering all sign-ins. A deliberate trusted-network exemption is reported as CA001.",
     _kl_location_exclusion),
    ("KL3", "Custom authentication strength name",
     "Only built-in MFA grant names are recognized. A custom strength that really requires "
     "MFA is treated as no MFA, so CA001 fires (false positive).",
     _kl_custom_strength),
    ("KL4", "Break-glass account with no tag and no naming match",
     "Break-glass detection is tag or name based. An untagged emergency account is counted as "
     "an ordinary admin: BG001 says too few, and CA002 reports its expected exclusion.",
     _kl_unlabeled_break_glass),
    ("KL5", "Eligible (just-in-time) admin outside role-targeted policy",
     "Role-targeted policy scope uses active assignments only. An eligible-only admin is "
     "reported by CA002 even if your provider would apply the policy on activation.",
     _kl_eligible_admin),
]


def run_known_limits() -> list[dict]:
    out = []
    for kid, title, desc, fn in KNOWN_LIMITS:
        t, subject, expect = fn()
        fired = {(f.check, f.subject) for f in checks.run(t)}
        actual = {k: k in fired for k in expect}
        out.append({"id": kid, "title": title, "description": desc, "subject": subject,
                    "expected": {f"{c} {s}": v for (c, s), v in expect.items()},
                    "actual": {f"{c} {s}": v for (c, s), v in actual.items()},
                    "as_documented": actual == expect})
    return out


def evaluate(n: int = 30, seed: int = 1, roundtrip: bool = True) -> EvalResult:
    scores = {cid: CheckScore(cid) for cid in checks.CHECKS}
    res = EvalResult(n, scores)
    for i in range(n):
        s = generate(seed + i)
        t = _roundtrip(s, PROFILES[i % len(PROFILES)]) if roundtrip else s.tenant
        if t.warnings:
            res.errors.extend(f"seed {seed + i}: {w}" for w in t.warnings)
        pred = {(f.check, f.subject) for f in checks.run(t)}
        for cid in checks.CHECKS:
            p = {x for x in pred if x[0] == cid}
            g = {x for x in s.truth if x[0] == cid}
            scores[cid].tp += len(p & g)
            scores[cid].fp += len(p - g)
            scores[cid].fn += len(g - p)
        res.hard_negatives += len(s.hard_negatives)
        res.hard_negative_hits.extend(sorted(pred & s.hard_negatives))
    res.known_limits = run_known_limits()
    return res


def _pct(x: float | None) -> str:
    return "n/a" if x is None else f"{100 * x:.1f}%"


def render(res: EvalResult, fmt: str = "text") -> str:
    rows = [(s.check, checks.CHECKS[s.check].title, s.tp, s.fp, s.fn, _pct(s.precision), _pct(s.recall))
            for s in res.scores.values()]
    kl = [(k["id"], k["title"], "yes" if k["as_documented"] else "NO") for k in res.known_limits]
    if fmt == "md":
        out = [f"Seeded eval over {res.tenants} synthetic tenants.", "",
               "| Check | Title | TP | FP | FN | Precision | Recall |", "|---|---|---|---|---|---|---|"]
        out += ["| " + " | ".join(map(str, r)) + " |" for r in rows]
        out += ["", f"Hard negatives: {res.hard_negatives} checked, {len(res.hard_negative_hits)} fired.", "",
                "| Known limit | Case | Behaves as documented |", "|---|---|---|"]
        out += ["| " + " | ".join(r) + " |" for r in kl]
        return "\n".join(out) + "\n"
    w = max(len(r[1]) for r in rows)
    out = [f"Seeded eval over {res.tenants} synthetic tenants", "",
           f"{'check':<7} {'title':<{w}} {'TP':>4} {'FP':>4} {'FN':>4} {'prec':>7} {'recall':>7}"]
    out += [f"{r[0]:<7} {r[1]:<{w}} {r[2]:>4} {r[3]:>4} {r[4]:>4} {r[5]:>7} {r[6]:>7}" for r in rows]
    out += ["", f"hard negatives: {res.hard_negatives} checked, {len(res.hard_negative_hits)} fired"]
    out += [f"  fired: {c} {s}" for c, s in res.hard_negative_hits]
    out += ["", "known limits (behaves as documented?):"]
    out += [f"  {r[0]} {r[2]:<3} {r[1]}" for r in kl]
    if res.errors:
        out += ["", "load warnings:"] + [f"  {e}" for e in res.errors[:20]]
    return "\n".join(out) + "\n"
