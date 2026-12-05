"""Synthetic tenants with planted issues and a ground-truth answer key.

Every name and domain here is made up (all domains end in .example). Nothing in
this module reads a real directory.

generate(seed) returns (tenant, truth, hard_negatives):
  truth           set of (check_id, subject) the checks should report
  hard_negatives  set of (check_id, subject) that look suspicious but must NOT fire
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field
from datetime import date, timedelta

from .model import RoleAssignment, Settings, SignIn, Tenant, User

AS_OF = date(2026, 12, 1)

FIRST = """ava ben cara dev eli fay gus hana ivo jade kai lena milo nia omar pia quin rosa
sami tess uri vera wes xena yuri zoe abel bria cruz dina emil flor gwen hugo iris jon""".split()
LAST = """alder birch cedar dale elm fenn grove heath ivey juniper knoll larch moss north
oakes pine quarry reed stone thorn vale wren yarrow ash brook clay""".split()
ORGS = ["cedarline", "harbor-tools", "bluefield-labs", "quartz-ridge", "pinecone-works", "tidewater-co"]

ADMIN_ROLES = [
    "Global Administrator", "Security Administrator", "User Administrator",
    "Exchange Administrator", "SharePoint Administrator", "Helpdesk Administrator",
]
PLANTS = (
    "no_method", "weak_only", "admin_no_pr", "stale_user", "stale_admin", "disabled_with_role",
    "bg_count", "bg_not_excluded", "bg_weak", "bg_recent", "svc_interactive", "guest_admin",
    "ca_report_only", "ca_broad_exclusion", "admin_excluded", "legacy_not_blocked",
    "extra_report_only",
)

# A mixed, readable scenario for `mfa-audit demo` and the example report.
DEMO_PLANTS = [
    "no_method", "weak_only", "admin_no_pr", "stale_user", "stale_admin", "disabled_with_role",
    "bg_weak", "bg_recent", "svc_interactive", "guest_admin", "ca_broad_exclusion", "extra_report_only",
]


@dataclass
class Synth:
    tenant: Tenant
    truth: set[tuple[str, str]] = field(default_factory=set)
    hard_negatives: set[tuple[str, str]] = field(default_factory=set)
    planted: list[str] = field(default_factory=list)
    fresh: list[str] = field(default_factory=list)  # plain members free for planting
    admins: list[str] = field(default_factory=list)
    eligible_admin: str = ""
    bg: list[str] = field(default_factory=list)
    services: list[str] = field(default_factory=list)
    guests: list[str] = field(default_factory=list)

    def take(self) -> str:
        return self.fresh.pop()


def _ago(days: int) -> date:
    return AS_OF - timedelta(days=days)


def baseline_policies() -> list[dict]:
    ea = ["EmergencyAccess"]
    return [
        {"id": "ca-01", "name": "Require MFA for all users", "state": "enabled",
         "users": {"include": ["All"], "exclude_groups": list(ea)},
         "apps": {"include": ["All"]}, "grant": {"operator": "OR", "controls": ["mfa"]}},
        {"id": "ca-02", "name": "Phishing-resistant MFA for admins", "state": "enabled",
         "users": {"include_roles": list(ADMIN_ROLES), "exclude_groups": list(ea)},
         "apps": {"include": ["All"]}, "grant": {"operator": "OR", "controls": ["phishing_resistant_mfa"]}},
        {"id": "ca-03", "name": "Block legacy authentication", "state": "enabled",
         "users": {"include": ["All"], "exclude_groups": list(ea)}, "apps": {"include": ["All"]},
         "conditions": {"client_app_types": ["exchange_active_sync", "other"]},
         "grant": {"operator": "OR", "controls": ["block"]}},
        {"id": "ca-04", "name": "Compliant device for finance portal", "state": "enabled",
         "users": {"include_groups": ["Finance"], "exclude_groups": list(ea)},
         "apps": {"include": ["finance-portal"]}, "grant": {"operator": "OR", "controls": ["compliant_device"]}},
        {"id": "ca-05", "name": "Old MFA pilot (retired)", "state": "disabled",
         "users": {"include_groups": ["Engineering"]}, "apps": {"include": ["All"]},
         "grant": {"operator": "OR", "controls": ["mfa"]}},
    ]


def baseline(seed: int) -> Synth:
    rng = random.Random(seed)
    dom = rng.choice(ORGS) + ".example"
    t = Tenant(users={}, settings=Settings(as_of=AS_OF))
    s = Synth(t)
    names = [(f, la) for f in FIRST for la in LAST]
    rng.shuffle(names)

    def add(uid, display, methods, last=None, interactive=True, **kw) -> str:
        created = kw.pop("created", _ago(rng.randint(200, 1500)))
        t.users[uid] = User(id=uid, display_name=display, created=created, **kw)
        t.methods[uid] = set(methods)
        if last is not None:
            t.signins[uid] = SignIn(_ago(last), _ago(last) if interactive else None, 0)
        return uid

    members = []
    for f, la in names[: rng.randint(32, 56)]:
        extra = rng.choice([[], [], ["sms"], ["fido2"], ["software_oath"]])
        members.append(add(f"{f}.{la}@{dom}", f"{f.title()} {la.title()}",
                           ["password", "microsoft_authenticator", *extra], rng.randint(0, 60)))
    depts = ["Sales", "Engineering", "Finance", "Support"]
    for i, uid in enumerate(members):
        t.groups.setdefault(depts[i % len(depts)], set()).add(uid)
    t.groups["Staff"] = set(depts)  # nested groups
    t.groups["Contractors"] = set()

    # admins: FIDO2 registered; one also keeps SMS (hard negative); one eligible-only
    for i, role in enumerate(ADMIN_ROLES[:4]):
        uid = members[i]
        t.methods[uid] |= {"fido2"} | ({"sms"} if i == 1 else set())
        t.roles[uid] = [RoleAssignment(role, "eligible" if i == 3 else "active")]
        s.admins.append(uid)
        s.hard_negatives |= {("MFA003", uid), ("MFA002", uid), ("CA002", uid)}
    s.eligible_admin = members[3]
    # non-privileged role (hard negative for admin checks)
    t.roles[members[4]] = [RoleAssignment("Reports Reader")]
    s.hard_negatives |= {("MFA003", members[4]), ("GST001", members[4])}
    # SMS plus an app is fine
    t.methods[members[5]] = {"password", "sms", "microsoft_authenticator"}
    s.hard_negatives.add(("MFA002", members[5]))
    # just under the stale threshold
    t.signins[members[6]] = SignIn(_ago(t.settings.stale_days - 1), _ago(t.settings.stale_days - 1))
    s.hard_negatives.add(("ACC001", members[6]))
    s.fresh = members[7:]
    rng.shuffle(s.fresh)

    # new hire who has not signed in yet (not stale)
    nh = add(f"new.hire@{dom}", "New Hire", ["password", "microsoft_authenticator"], created=_ago(5))
    s.hard_negatives.add(("ACC001", nh))

    # break-glass: one found by name, one by tag only; drill sign-in 30-80 days ago
    bg1 = add(f"breakglass-01@{dom}", "Emergency access 1", ["password", "fido2"], rng.randint(30, 80))
    bg2 = add(f"ea-admin-02@{dom}", "Tier zero standby", ["password", "fido2"], rng.randint(30, 80),
              tags=frozenset({"break-glass"}))
    for b in (bg1, bg2):
        t.roles[b] = [RoleAssignment("Global Administrator")]
        s.hard_negatives |= {("BG002", b), ("BG004", b), ("CA002", b), ("CA006", b), ("ACC001", b),
                             ("ACC002", b), ("MFA003", b)}
    t.groups["EmergencyAccess"] = {bg1, bg2}
    s.bg = [bg1, bg2]
    s.hard_negatives.add(("BG001", "tenant"))

    # service and shared accounts: non-interactive only
    for uid, kind in ((f"svc-backup@{dom}", "service"), (f"svc-scanner@{dom}", "service"),
                      (f"frontdesk@{dom}", "shared"), (f"svc-legacy-sync@{dom}", "user")):
        add(uid, uid.split("@")[0], [], rng.randint(0, 3), interactive=False, account_type=kind)
        s.services.append(uid)
        s.hard_negatives |= {("SVC001", uid), ("MFA001", uid)}

    # guests
    for f, la in names[60 : 60 + rng.randint(2, 4)]:
        uid = add(f"{f}.{la}@partner-{rng.choice(ORGS)}.example", f"{f.title()} {la.title()} (guest)",
                  ["microsoft_authenticator"], rng.randint(0, 40), user_type="guest")
        s.guests.append(uid)
        s.hard_negatives.add(("GST001", uid))

    # disabled leavers with no roles
    for f, la in names[70 : 70 + rng.randint(2, 3)]:
        uid = add(f"{f}.{la}@{dom}", f"{f.title()} {la.title()}", ["microsoft_authenticator"],
                  rng.randint(100, 300), enabled=False)
        s.hard_negatives |= {("ACC003", uid), ("ACC001", uid), ("CA006", uid)}

    for uid in rng.sample(sorted(t.users), 3):
        if uid in t.signins:
            t.signins[uid].legacy_auth_count = rng.randint(1, 4)
    t.policies = baseline_policies()
    s.hard_negatives |= {("CA001", "tenant"), ("CA005", "tenant"), ("CA004", "ca-05"), ("CA003", "ca-01")}
    return s


def _policy(t: Tenant, pid: str) -> dict:
    return next(p for p in t.policies if p["id"] == pid)


def plant(s: Synth, name: str, rng: random.Random) -> None:
    t = s.tenant
    s.planted.append(name)
    if name == "no_method":
        uid = s.take()
        t.methods[uid] = rng.choice([{"password"}, set()])
        s.truth.add(("MFA001", uid))
    elif name == "weak_only":
        uid = s.take()
        t.methods[uid] = rng.choice([{"password", "sms"}, {"voice"}, {"sms", "email"}])
        s.truth.add(("MFA002", uid))
    elif name == "admin_no_pr":
        uid = s.take()
        t.roles[uid] = [RoleAssignment("SharePoint Administrator")]
        t.methods[uid] = rng.choice([{"password", "microsoft_authenticator"}, {"password", "sms", "software_oath"}])
        s.admins.append(uid)
        s.truth.add(("MFA003", uid))
    elif name == "stale_user":
        uid = s.take()
        if rng.random() < 0.5:
            t.signins[uid] = SignIn(_ago(rng.randint(120, 400)), None)
        else:
            t.signins.pop(uid, None)
        s.truth.add(("ACC001", uid))
    elif name == "stale_admin":
        uid = s.take()
        t.roles[uid] = [RoleAssignment("Exchange Administrator")]
        t.methods[uid] |= {"fido2"}
        t.signins[uid] = SignIn(_ago(rng.randint(150, 500)), None)
        s.admins.append(uid)
        s.truth.add(("ACC002", uid))
    elif name == "disabled_with_role":
        uid = s.take()
        t.users[uid].enabled = False
        t.roles[uid] = [RoleAssignment(rng.choice(["Helpdesk Administrator", "Reports Reader"]))]
        s.truth.add(("ACC003", uid))
    elif name == "bg_count":
        drop = s.bg[: rng.choice([1, 2])]
        for b in drop:
            del t.users[b]
            t.methods.pop(b, None)
            t.signins.pop(b, None)
            t.roles.pop(b, None)
            t.groups["EmergencyAccess"].discard(b)
        s.bg = [b for b in s.bg if b not in drop]
        s.truth.add(("BG001", "tenant"))
        s.hard_negatives.discard(("BG001", "tenant"))
    elif name == "bg_not_excluded" and s.bg:
        b = s.bg[0]
        t.groups["EmergencyAccess"].discard(b)
        s.truth.add(("BG002", b))
        s.hard_negatives.discard(("BG002", b))
    elif name == "bg_weak" and s.bg:
        b = s.bg[-1]
        t.methods[b] = rng.choice([{"password", "microsoft_authenticator"}, {"password", "sms"}, {"password"}])
        s.truth.add(("BG003", b))
    elif name == "bg_recent" and s.bg:
        b = rng.choice(s.bg)
        t.signins[b] = SignIn(_ago(rng.randint(0, 5)), _ago(rng.randint(0, 5)))
        d = max(t.signins[b].last_sign_in, t.signins[b].last_interactive)
        if (AS_OF - d).days <= t.settings.bg_recent_days:
            s.truth.add(("BG004", b))
            s.hard_negatives.discard(("BG004", b))
    elif name == "svc_interactive":
        uid = rng.choice(s.services)
        t.signins[uid].last_interactive = _ago(rng.randint(1, 30))
        s.truth.add(("SVC001", uid))
        s.hard_negatives.discard(("SVC001", uid))
    elif name == "guest_admin" and s.guests:
        uid = s.guests[0]
        t.roles[uid] = [RoleAssignment("User Administrator")]
        t.methods[uid] |= {"fido2"}
        s.admins.append(uid)
        s.truth.add(("GST001", uid))
        s.hard_negatives.discard(("GST001", uid))
    elif name == "ca_report_only":
        _policy(t, "ca-01")["state"] = "report_only"
        s.truth |= {("CA001", "tenant"), ("CA004", "ca-01")}
        s.hard_negatives.discard(("CA001", "tenant"))
    elif name == "ca_broad_exclusion":
        k = rng.randint(6, 10)
        picked = [s.take() for _ in range(min(k, len(s.fresh) - 4))]
        t.groups["Contractors"] |= set(picked)
        _policy(t, "ca-01")["users"]["exclude_groups"].append("Contractors")
        s.truth.add(("CA003", "ca-01"))
        s.hard_negatives.discard(("CA003", "ca-01"))
    elif name == "admin_excluded":
        uid = s.admins[0]
        _policy(t, "ca-01")["users"].setdefault("exclude", []).append(uid)
        _policy(t, "ca-02")["state"] = "disabled"
        s.hard_negatives.discard(("CA002", uid))
    elif name == "legacy_not_blocked":
        t.policies = [p for p in t.policies if p["id"] != "ca-03"]
        s.truth.add(("CA005", "tenant"))
        s.hard_negatives.discard(("CA005", "tenant"))
    elif name == "extra_report_only":
        t.policies.append({"id": "ca-09", "name": "MFA for cloud admin portal (pilot)", "state": "report_only",
                           "users": {"include": ["All"], "exclude_groups": ["EmergencyAccess"]},
                           "apps": {"include": ["cloud-admin-portal"]},
                           "grant": {"operator": "OR", "controls": ["mfa"]}})
        s.truth.add(("CA004", "ca-09"))
    else:
        s.planted.pop()


def _coverage_truth(s: Synth) -> None:
    """Expected CA002/CA006 from the generator's own knowledge of which policy changed.

    Kept independent of coverage.py: it reasons about the three baseline
    MFA policies directly instead of evaluating policy JSON.
    """
    t = s.tenant
    ca01 = _policy(t, "ca-01")
    ca02 = _policy(t, "ca-02")
    ca01_on = ca01["state"] == "enabled"
    ca02_on = ca02["state"] == "enabled"
    contractors = t.groups["Contractors"] if "Contractors" in ca01["users"]["exclude_groups"] else set()
    excluded = set(ca01["users"].get("exclude", []))
    for uid, u in t.users.items():
        if not u.enabled or uid in s.bg:
            continue
        covered = ca01_on and uid not in contractors and uid not in excluded
        is_admin = any(r.is_privileged for r in t.roles.get(uid, []))
        if is_admin and ca02_on:
            active = {r.role for r in t.roles[uid] if r.status == "active"}
            covered = covered or bool(active & set(ca02["users"]["include_roles"]))
        if not covered:
            s.truth.add(("CA002" if is_admin else "CA006", uid))
            s.hard_negatives.discard(("CA002" if is_admin else "CA006", uid))


def generate(seed: int, plants: list[str] | None = None) -> Synth:
    rng = random.Random(seed * 7919 + 1)
    s = baseline(seed)
    if plants is None:
        ca = rng.choice(["ca_report_only", "ca_broad_exclusion", "admin_excluded", None])
        plants = [p for p in PLANTS if not p.startswith(("ca_", "admin_excluded")) and rng.random() < 0.55]
        if ca:
            plants.append(ca)
        rng.shuffle(plants)
        # bg_count last so other break-glass plants have accounts to work on
        plants.sort(key=lambda p: p == "bg_count")
    for p in plants:
        plant(s, p, rng)
    if "bg_count" in s.planted:
        for c in ("BG002", "BG003", "BG004"):
            s.truth = {(k, v) for k, v in s.truth if not (k == c and v not in s.bg)}
    _coverage_truth(s)
    return s
