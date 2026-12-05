"""Audit checks. Each check has an id, severity, plain explanation and a fix."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import asdict, dataclass, field

from . import coverage as cv
from . import methods as m
from .model import Tenant

SEVERITIES = ("critical", "high", "medium", "low", "info")


@dataclass(frozen=True)
class Check:
    id: str
    title: str
    severity: str
    explanation: str
    fix: str


@dataclass
class Finding:
    check: str
    title: str
    severity: str
    subject: str
    message: str
    fix: str
    evidence: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


CHECKS: dict[str, Check] = {}
_RUNNERS: dict[str, Callable[[Tenant, dict], Iterator[Finding]]] = {}


def check(id: str, title: str, severity: str, explanation: str, fix: str):
    def deco(fn):
        CHECKS[id] = Check(id, title, severity, explanation, fix)
        _RUNNERS[id] = fn
        return fn

    return deco


def _f(cid: str, subject: str, message: str, severity: str | None = None, **evidence) -> Finding:
    c = CHECKS[cid]
    return Finding(cid, c.title, severity or c.severity, subject, message, c.fix, evidence)


def _people(t: Tenant):
    """Enabled interactive humans, excluding break-glass and service accounts."""
    for uid, u in sorted(t.users.items()):
        if u.enabled and not t.is_service(uid) and not t.is_break_glass(uid):
            yield uid


def _bg(t: Tenant) -> list[str]:
    return [uid for uid in sorted(t.users) if t.users[uid].enabled and t.is_break_glass(uid)]


def _stale(t: Tenant, uid: str) -> tuple[bool, str]:
    s = t.signins.get(uid)
    last = s.last_sign_in if s else None
    if last is None:
        created = t.users[uid].created
        age = t.days_since(created)
        if age is None or age > t.settings.stale_days:
            return True, "never signed in" + (f" (created {age} days ago)" if age is not None else "")
        return False, ""
    d = t.days_since(last)
    return d > t.settings.stale_days, f"last sign-in {d} days ago"


# ---- method checks -------------------------------------------------------
@check(
    "MFA001", "User has no MFA method", "high",
    "The account can only sign in with a password (or nothing registered). Any policy that "
    "requires MFA will either block it or force registration at the next sign-in, which an "
    "attacker holding the password could complete first.",
    "Register a strong method (passkey/FIDO2 or an authenticator app) through a supervised "
    "flow, for example a temporary access pass issued after identity checks.",
)
def _mfa001(t, ctx):
    for uid in _people(t):
        if not m.has_mfa(t.methods.get(uid, set())):
            yield _f("MFA001", uid, "no MFA-capable method registered",
                     methods=sorted(t.methods.get(uid, set())))


@check(
    "MFA002", "Only weak MFA methods (SMS, voice or email)", "medium",
    "SMS and voice codes travel over the phone network and can be intercepted, phished or "
    "redirected by a SIM swap. NIST SP 800-63B treats PSTN out-of-band as a restricted "
    "authenticator.",
    "Register an authenticator app or a passkey, then plan to retire SMS and voice.",
)
def _mfa002(t, ctx):
    for uid in _people(t):
        ms = t.methods.get(uid, set())
        if m.weak_only(ms):
            yield _f("MFA002", uid, "only " + ", ".join(sorted(ms)) + " registered", methods=sorted(ms))


@check(
    "MFA003", "Admin without a phishing-resistant method", "high",
    "Privileged accounts are the main phishing target. Push, OTP and SMS can all be relayed by "
    "an adversary-in-the-middle page; FIDO2/passkeys, certificates and platform authenticators "
    "are bound to the real site or channel.",
    "Register a FIDO2 key or passkey (or certificate-based auth) and require a phishing-"
    "resistant authentication strength for admin roles.",
)
def _mfa003(t, ctx):
    for uid in _people(t):
        if t.is_admin(uid) and not m.has_phishing_resistant(t.methods.get(uid, set())):
            roles = sorted(r.role for r in t.roles[uid] if r.is_privileged)
            yield _f("MFA003", uid, f"holds {', '.join(roles)}; strongest method is "
                     f"{m.best(t.methods.get(uid, set()))}, not phishing-resistant", roles=roles)


# ---- lifecycle checks ----------------------------------------------------
@check(
    "ACC001", "Stale account", "low",
    "An enabled account nobody uses is an unwatched door: its password can be sprayed and no "
    "owner will notice a strange sign-in.",
    "Confirm the owner; disable the account, then delete it after your retention period.",
)
def _acc001(t, ctx):
    for uid, u in sorted(t.users.items()):
        if u.enabled and not t.is_admin(uid) and not t.is_break_glass(uid):
            stale, why = _stale(t, uid)
            if stale:
                yield _f("ACC001", uid, why)


@check(
    "ACC002", "Stale admin", "high",
    "A privileged account with no recent sign-in is standing privilege nobody needs. If it is "
    "taken over, the first sign-in in months will look like the owner returning.",
    "Remove the role (or make it eligible-only through just-in-time activation) and disable the "
    "account if it is unused.",
)
def _acc002(t, ctx):
    for uid, u in sorted(t.users.items()):
        if u.enabled and t.is_admin(uid) and not t.is_break_glass(uid):
            stale, why = _stale(t, uid)
            if stale:
                yield _f("ACC002", uid, why)


@check(
    "ACC003", "Disabled account still holds roles", "medium",
    "Disabling an account blocks sign-in but leaves its role assignments. Re-enabling it, by "
    "mistake or by an attacker with directory write access, restores the privilege at once.",
    "Remove role assignments as part of the leaver process, not only the sign-in block.",
)
def _acc003(t, ctx):
    for uid, u in sorted(t.users.items()):
        if not u.enabled and t.roles.get(uid):
            roles = sorted(r.role for r in t.roles[uid])
            sev = "high" if t.is_admin(uid) else None
            yield _f("ACC003", uid, "disabled but assigned " + ", ".join(roles), sev, roles=roles)


# ---- break-glass checks --------------------------------------------------
@check(
    "BG001", "Too few break-glass accounts", "high",
    "Emergency access accounts are the way back in when federation, MFA or conditional access "
    "fails. Microsoft recommends two or more so one lost credential does not lock you out.",
    "Create two cloud-only emergency accounts with phishing-resistant credentials stored "
    "separately, tag them, and exclude them from blocking policies.",
)
def _bg001(t, ctx):
    n = len(_bg(t))
    if n < 2:
        yield _f("BG001", "tenant", f"{n} break-glass account(s) found, 2 recommended",
                 "critical" if n == 0 else None, count=n)


@check(
    "BG002", "Break-glass account in scope of an enforced policy", "high",
    "A break-glass account that is subject to an enforced conditional-access policy can be "
    "locked out by the very outage or misconfiguration it exists for. Excluding it is expected; "
    "report-only policies do not need an exclusion.",
    "Exclude the emergency-access group from every enforced policy that blocks or requires "
    "controls, and protect the accounts with phishing-resistant credentials instead.",
)
def _bg002(t, ctx):
    for uid in _bg(t):
        hits = [str(p.get("id")) for p in t.policies
                if cv.state(p) == "enabled" and cv.controls(p) and cv.scope(t, p, uid)[0]]
        if hits:
            yield _f("BG002", uid, "in scope of " + ", ".join(hits), policies=hits)


@check(
    "BG003", "Break-glass account without a phishing-resistant method", "high",
    "Emergency accounts are excluded from conditional access, so their own credential is the "
    "only protection. Microsoft's guidance is a FIDO2 passkey or certificate-based auth.",
    "Register a FIDO2 security key (or certificate) for each emergency account, kept in "
    "separate secure locations.",
)
def _bg003(t, ctx):
    for uid in _bg(t):
        ms = t.methods.get(uid, set())
        if not m.has_phishing_resistant(ms):
            yield _f("BG003", uid, f"strongest method is {m.best(ms)}, not phishing-resistant", methods=sorted(ms))


@check(
    "BG004", "Break-glass account signed in recently", "medium",
    "Emergency accounts should almost never sign in. A recent sign-in is either a scheduled "
    "validation drill or something that needs an incident review; either way, someone should "
    "have been alerted.",
    "Confirm the sign-in matches a drill or a declared emergency, and make sure an alert fires "
    "on every emergency-account sign-in.",
)
def _bg004(t, ctx):
    for uid in _bg(t):
        s = t.signins.get(uid)
        dates = [d for d in (s.last_sign_in, s.last_interactive) if d] if s else []
        if dates:
            d = t.days_since(max(dates))
            if d <= t.settings.bg_recent_days:
                yield _f("BG004", uid, f"signed in {d} day(s) ago", days=d)


# ---- account type checks -------------------------------------------------
@check(
    "SVC001", "Service or shared account with interactive sign-in", "medium",
    "Service and shared accounts should authenticate non-interactively. Interactive sign-ins "
    "mean a person is typing a shared password, which defeats attribution and usually MFA.",
    "Move the workload to a managed identity or app credential; for shared mailboxes, block "
    "sign-in and grant delegated access instead.",
)
def _svc001(t, ctx):
    for uid, u in sorted(t.users.items()):
        if u.enabled and t.is_service(uid):
            s = t.signins.get(uid)
            if s and s.last_interactive:
                d = t.days_since(s.last_interactive)
                if d <= t.settings.stale_days:
                    yield _f("SVC001", uid, f"interactive sign-in {d} day(s) ago", days=d)


@check(
    "GST001", "Guest user with an admin role", "high",
    "A guest's credentials and MFA are managed by another organization. Giving it a privileged "
    "role hands your tenant's control to their security posture.",
    "Remove the role or replace the guest with a member account under your own policies.",
)
def _gst001(t, ctx):
    for uid, u in sorted(t.users.items()):
        if u.enabled and u.is_guest and t.is_admin(uid):
            roles = sorted(r.role for r in t.roles[uid] if r.is_privileged)
            yield _f("GST001", uid, "guest holds " + ", ".join(roles), roles=roles)


# ---- conditional-access checks -------------------------------------------
@check(
    "CA001", "No enforced MFA policy for all users and all apps", "high",
    "Without one enabled baseline policy that targets all users and all cloud apps, MFA "
    "depends on per-app or per-group policies, and anything left out signs in with a password.",
    "Create one enabled policy: users All (exclude only the emergency-access group), apps All, "
    "grant require MFA.",
)
def _ca001(t, ctx):
    if not any(cv.enforces_mfa_everywhere(p) and cv.targets_all_users(p) for p in t.policies):
        ro = [str(p.get("id")) for p in t.policies
              if cv.state(p) == "report_only" and cv.requires_mfa(p) and cv.targets_all_users(p)]
        msg = "no enabled all-users, all-apps MFA policy"
        if ro:
            msg += "; report-only candidate(s): " + ", ".join(ro)
        yield _f("CA001", "tenant", msg, report_only=ro)


@check(
    "CA002", "Admin not covered by an enforced MFA policy", "high",
    "This privileged account can reach at least some cloud apps without conditional access "
    "requiring MFA.",
    "Add an enabled policy that targets the admin roles, all apps, and requires phishing-"
    "resistant MFA; remove the exclusion that leaves this admin out.",
)
def _ca002(t, ctx):
    cov = ctx["coverage"]
    for uid in _people(t):
        if t.is_admin(uid) and cov[uid].status == "uncovered":
            yield _f("CA002", uid, "; ".join(cov[uid].reasons), reasons=cov[uid].reasons)


@check(
    "CA003", "MFA policy exclusion is too broad", "medium",
    "Every exclusion is a hole in the policy. Excluding the emergency-access group is expected; "
    "excluding whole departments, contractors or roles usually outlives the reason it was added.",
    "Shrink the exclusion to named accounts with an owner and an expiry date, or move the "
    "excluded users to a policy with an equivalent control.",
)
def _ca003(t, ctx):
    people = list(_people(t)) + [uid for uid in sorted(t.users)
                                 if t.users[uid].enabled and t.is_service(uid)]
    limit = max(t.settings.broad_exclusion_min, t.settings.broad_exclusion_fraction * len(people))
    for p in t.policies:
        if cv.state(p) != "enabled" or not cv.requires_mfa(p):
            continue
        excluded = [uid for uid in people if cv.scope(t, p, uid)[1].startswith("excluded")]
        if len(excluded) > limit:
            yield _f("CA003", str(p.get("id")),
                     f"excludes {len(excluded)} enabled non-break-glass users (limit {limit:g})",
                     excluded=excluded)


@check(
    "CA004", "Report-only policy counted as not enforcing", "low",
    "A report-only policy logs what it would have done but grants nothing and blocks nothing. "
    "This audit treats it as absent for coverage.",
    "Review its sign-in impact, then switch it to enabled, or delete it if it was abandoned.",
)
def _ca004(t, ctx):
    for p in t.policies:
        if cv.state(p) == "report_only" and (cv.requires_mfa(p) or cv.blocks(p)):
            yield _f("CA004", str(p.get("id")), f"{p.get('name', '')} is report-only".strip())


@check(
    "CA005", "Legacy authentication not blocked", "high",
    "Legacy protocols (IMAP, POP, SMTP AUTH, older Exchange ActiveSync clients) cannot do MFA, "
    "so a password alone works there even when every MFA policy is in place.",
    "Enable a policy: users All (exclude emergency access), apps All, client apps Exchange "
    "ActiveSync and Other clients, grant Block.",
)
def _ca005(t, ctx):
    def blocks_legacy(p):
        cat = {c.lower() for c in (p.get("conditions", {}) or {}).get("client_app_types", [])}
        return (cv.state(p) == "enabled" and cv.blocks(p) and cv.all_apps(p)
                and cv.targets_all_users(p) and cv.LEGACY_CLIENTS <= cat)

    if not any(blocks_legacy(p) for p in t.policies):
        users = sorted(uid for uid, s in t.signins.items() if s.legacy_auth_count > 0)
        msg = "no enabled all-users block policy for legacy clients"
        if users:
            msg += f"; {len(users)} user(s) with legacy sign-ins"
        yield _f("CA005", "tenant", msg, legacy_users=users)



@check(
    "CA006", "User not covered by an enforced MFA policy", "medium",
    "No enabled conditional-access policy requires MFA for this user across all cloud apps.",
    "Bring the user into the baseline all-users MFA policy or remove the exclusion that "
    "leaves them out.",
)
def _ca006(t, ctx):
    cov = ctx["coverage"]
    for uid, u in sorted(t.users.items()):
        if (u.enabled and not t.is_break_glass(uid) and not t.is_admin(uid)
                and cov[uid].status == "uncovered"):
            yield _f("CA006", uid, "; ".join(cov[uid].reasons), reasons=cov[uid].reasons)


def run(t: Tenant, only: set[str] | None = None) -> list[Finding]:
    ctx = {"coverage": cv.compute(t)}
    out: list[Finding] = []
    for cid, fn in _RUNNERS.items():
        if only is None or cid in only:
            out.extend(fn(t, ctx))
    return sorted(out, key=lambda f: (SEVERITIES.index(f.severity), f.check, f.subject))
