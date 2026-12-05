"""Conditional-access MFA coverage.

A user is covered when at least one ENABLED policy requires MFA for ALL cloud
apps, with no narrowing conditions, and the user is in scope. Scope follows the
usual conditional-access rule: an exclusion always beats an inclusion.

Simplified policy shape (all keys optional except id):

  {"id": "ca-01", "name": "...", "state": "enabled|disabled|report_only",
   "users": {"include": ["All" | user ids | "GuestsOrExternalUsers"],
             "include_groups": [], "include_roles": [],
             "exclude": [], "exclude_groups": [], "exclude_roles": []},
   "apps": {"include": ["All" | app ids], "exclude": []},
   "conditions": {"client_app_types": ["all"], "locations": {"include": ["All"], "exclude": []},
                  "platforms": {"include": ["all"], "exclude": []}, "sign_in_risk": []},
   "grant": {"operator": "OR|AND", "controls": ["mfa", "block", "compliant_device", ...]}}
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .model import Tenant

MFA_CONTROLS = frozenset(
    {
        "mfa",
        "phishing_resistant_mfa",
        "authentication_strength:mfa",
        "authentication_strength:passwordless",
        "authentication_strength:phishing_resistant",
    }
)
LEGACY_CLIENTS = frozenset({"exchange_active_sync", "other"})
GUEST_TOKEN = "guestsorexternalusers"


def state(p: dict) -> str:
    s = str(p.get("state", "enabled")).lower().replace("-", "_")
    return "report_only" if s in ("enabledforreportingbutnotenforced", "reportonly") else s


def controls(p: dict) -> set[str]:
    return {str(c).lower() for c in p.get("grant", {}).get("controls", [])}


def requires_mfa(p: dict) -> bool:
    """True when every way of satisfying the grant includes MFA."""
    c = controls(p)
    if not c or "block" in c:
        return False
    if str(p.get("grant", {}).get("operator", "OR")).upper() == "AND":
        return bool(c & MFA_CONTROLS)
    return c <= MFA_CONTROLS


def blocks(p: dict) -> bool:
    return "block" in controls(p)


def all_apps(p: dict) -> bool:
    apps = p.get("apps", {"include": ["All"]})
    return "all" in {a.lower() for a in apps.get("include", [])} and not apps.get("exclude")


def narrowing(p: dict) -> list[str]:
    """Conditions that make a policy apply to less than every sign-in."""
    out = []
    cond = p.get("conditions", {}) or {}
    cat = {c.lower() for c in cond.get("client_app_types", ["all"])}
    if cat and "all" not in cat:
        out.append("client apps limited to " + ", ".join(sorted(cat)))
    loc = cond.get("locations") or {}
    if loc.get("exclude"):
        out.append("locations exclude " + ", ".join(loc["exclude"]))
    if loc.get("include") and "all" not in {x.lower() for x in loc["include"]}:
        out.append("locations limited to " + ", ".join(loc["include"]))
    plat = cond.get("platforms") or {}
    if plat.get("exclude"):
        out.append("platforms exclude " + ", ".join(plat["exclude"]))
    if plat.get("include") and "all" not in {x.lower() for x in plat["include"]}:
        out.append("platforms limited to " + ", ".join(plat["include"]))
    for risk in ("sign_in_risk", "user_risk"):
        if cond.get(risk):
            out.append(f"{risk.replace('_', ' ')} only: " + ", ".join(cond[risk]))
    return out


def scope(t: Tenant, p: dict, uid: str) -> tuple[bool, str]:
    """(in_scope, reason). Exclusion beats inclusion; nested groups expand."""
    u = t.users[uid]
    s = p.get("users", {}) or {}
    groups = t.member_groups(uid)
    roles = t.active_roles(uid)
    lower = lambda xs: {str(x).lower() for x in xs}  # noqa: E731
    ex = lower(s.get("exclude", []))
    if uid.lower() in ex:
        return False, "excluded directly"
    if u.is_guest and GUEST_TOKEN in ex:
        return False, "excluded as guest"
    hit = sorted(set(s.get("exclude_groups", [])) & groups)
    if hit:
        return False, f"excluded via group {hit[0]}"
    hit = sorted(lower(s.get("exclude_roles", [])) & roles)
    if hit:
        return False, f"excluded via role {hit[0]}"
    inc = lower(s.get("include", []))
    if "all" in inc or uid.lower() in inc or (u.is_guest and GUEST_TOKEN in inc):
        return True, "included"
    if set(s.get("include_groups", [])) & groups:
        return True, "included via group"
    if lower(s.get("include_roles", [])) & roles:
        return True, "included via role"
    eligible = {r.role.lower() for r in t.roles.get(uid, []) if r.status != "active"}
    hit = sorted(lower(s.get("include_roles", [])) & eligible)
    if hit:
        return False, f"role {hit[0]} is eligible, not active"
    return False, "not in policy scope"


def targets_all_users(p: dict) -> bool:
    return "all" in {str(x).lower() for x in (p.get("users", {}) or {}).get("include", [])}


def enforces_mfa_everywhere(p: dict) -> bool:
    return state(p) == "enabled" and requires_mfa(p) and all_apps(p) and not narrowing(p)


@dataclass
class UserCoverage:
    user: str
    covered: bool
    status: str  # covered | uncovered | expected (break-glass) | disabled
    by: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    report_only_would_cover: bool = False


def explain(t: Tenant, p: dict, uid: str) -> str | None:
    """Why policy p does not give uid MFA everywhere, or None if it does."""
    label = f"{p.get('id')} ({p.get('name', '')})".replace(" ()", "")
    in_scope, why = scope(t, p, uid)
    st = state(p)
    if not in_scope:
        return f"{label}: {why}"
    if st == "report_only":
        return f"{label}: report-only, not enforced"
    if st != "enabled":
        return f"{label}: policy {st}"
    if not all_apps(p):
        return f"{label}: does not cover all cloud apps"
    nar = narrowing(p)
    if nar:
        return f"{label}: {'; '.join(nar)}"
    return None


def user_coverage(t: Tenant, uid: str) -> UserCoverage:
    u = t.users[uid]
    mfa_policies = [p for p in t.policies if requires_mfa(p)]
    by, reasons = [], []
    ro_cover = False
    for p in mfa_policies:
        r = explain(t, p, uid)
        if r is None:
            by.append(str(p.get("id")))
        else:
            reasons.append(r)
            if state(p) == "report_only" and scope(t, p, uid)[0] and all_apps(p) and not narrowing(p):
                ro_cover = True
    if not mfa_policies:
        reasons.append("no policy requires MFA")
    covered = bool(by)
    # policies that never targeted the user are noise unless nothing else explains the gap
    specific = [r for r in reasons if not r.endswith(": not in policy scope")]
    reasons = specific or reasons
    if not u.enabled:
        status = "disabled"
    elif covered:
        status = "covered"
    elif t.is_break_glass(uid):
        status = "expected"
    else:
        status = "uncovered"
    return UserCoverage(uid, covered, status, by, [] if covered else reasons, ro_cover and not covered)


def compute(t: Tenant) -> dict[str, UserCoverage]:
    return {uid: user_coverage(t, uid) for uid in sorted(t.users)}


def summary(cov: dict[str, UserCoverage]) -> dict[str, int]:
    out = {"covered": 0, "uncovered": 0, "expected": 0, "disabled": 0}
    for c in cov.values():
        out[c.status] += 1
    out["enabled"] = out["covered"] + out["uncovered"] + out["expected"]
    out["percent"] = round(100 * out["covered"] / max(1, out["covered"] + out["uncovered"]), 1)
    return out
