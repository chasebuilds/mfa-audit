from datetime import date, timedelta

import pytest

from mfa_audit.model import RoleAssignment, Settings, SignIn, Tenant, User

AS_OF = date(2026, 12, 1)
DOM = "test-org.example"


def ago(days):
    return AS_OF - timedelta(days=days)


def mfa_all(**kw):
    p = {"id": "ca-all", "name": "MFA all", "state": "enabled",
         "users": {"include": ["All"], "exclude_groups": ["EmergencyAccess"]},
         "apps": {"include": ["All"]}, "grant": {"operator": "OR", "controls": ["mfa"]}}
    p.update(kw)
    return p


def legacy_block():
    return {"id": "ca-legacy", "name": "Block legacy", "state": "enabled",
            "users": {"include": ["All"], "exclude_groups": ["EmergencyAccess"]}, "apps": {"include": ["All"]},
            "conditions": {"client_app_types": ["exchange_active_sync", "other"]},
            "grant": {"controls": ["block"]}}


class Builder:
    """Tiny clean tenant: two break-glass accounts, one member, all policies in place."""

    def __init__(self):
        self.t = Tenant(users={}, settings=Settings(as_of=AS_OF))
        self.t.groups["EmergencyAccess"] = set()
        for i in (1, 2):
            uid = self.user(f"breakglass-0{i}", methods={"fido2"}, last=40)
            self.t.roles[uid] = [RoleAssignment("Global Administrator")]
            self.t.groups["EmergencyAccess"].add(uid)
        self.t.policies = [mfa_all(), legacy_block()]

    def user(self, name, methods=("microsoft_authenticator",), last=3, interactive=True, roles=(), **kw):
        uid = name if "@" in name else f"{name}@{DOM}"
        kw.setdefault("created", ago(400))
        self.t.users[uid] = User(id=uid, display_name=name, **kw)
        self.t.methods[uid] = set(methods)
        if last is not None:
            self.t.signins[uid] = SignIn(ago(last), ago(last) if interactive else None)
        if roles:
            self.t.roles[uid] = [r if isinstance(r, RoleAssignment) else RoleAssignment(r) for r in roles]
        return uid


@pytest.fixture
def b():
    return Builder()


def found(t, check=None):
    from mfa_audit import checks

    return {(f.check, f.subject) for f in checks.run(t) if check is None or f.check == check}
