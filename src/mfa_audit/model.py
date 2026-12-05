"""Plain data types for an offline identity export."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date

PRIVILEGED_ROLES = frozenset(
    r.lower()
    for r in (
        "Global Administrator",
        "Privileged Role Administrator",
        "Privileged Authentication Administrator",
        "Security Administrator",
        "Conditional Access Administrator",
        "Authentication Administrator",
        "User Administrator",
        "Exchange Administrator",
        "SharePoint Administrator",
        "Application Administrator",
        "Cloud Application Administrator",
        "Helpdesk Administrator",
        "Billing Administrator",
        "Super Administrator",
        "Org Administrator",
        "App Administrator",
        "Group Administrator",
        "API Access Management Administrator",
    )
)


@dataclass
class User:
    id: str
    display_name: str = ""
    enabled: bool = True
    user_type: str = "member"  # member | guest
    account_type: str = "user"  # user | service | shared
    tags: frozenset[str] = frozenset()
    created: date | None = None

    @property
    def is_guest(self) -> bool:
        return self.user_type == "guest"


@dataclass
class RoleAssignment:
    role: str
    status: str = "active"  # active | eligible
    privileged: bool | None = None

    @property
    def is_privileged(self) -> bool:
        if self.privileged is not None:
            return self.privileged
        return self.role.lower() in PRIVILEGED_ROLES


@dataclass
class SignIn:
    last_sign_in: date | None = None
    last_interactive: date | None = None
    legacy_auth_count: int = 0


@dataclass
class BreakGlassRule:
    tag: str = "break-glass"
    name_patterns: tuple[str, ...] = (r"break[-_.]?glass", r"^emergency[-_.]?access")

    def matches(self, user: User) -> bool:
        if self.tag.lower() in {t.lower() for t in user.tags}:
            return True
        hay = (user.id, user.display_name)
        return any(re.search(p, h, re.I) for p in self.name_patterns for h in hay if h)


SERVICE_PATTERNS = (r"^svc[-_.]", r"^shared[-_.]", r"^service[-_.]")


@dataclass
class Settings:
    as_of: date
    stale_days: int = 90
    bg_recent_days: int = 7
    broad_exclusion_min: int = 3
    broad_exclusion_fraction: float = 0.05
    break_glass: BreakGlassRule = field(default_factory=BreakGlassRule)


@dataclass
class Tenant:
    users: dict[str, User]
    groups: dict[str, set[str]] = field(default_factory=dict)
    roles: dict[str, list[RoleAssignment]] = field(default_factory=dict)
    signins: dict[str, SignIn] = field(default_factory=dict)
    methods: dict[str, set[str]] = field(default_factory=dict)
    policies: list[dict] = field(default_factory=list)
    settings: Settings = field(default_factory=lambda: Settings(as_of=date.today()))
    warnings: list[str] = field(default_factory=list)

    # ---- derived views -------------------------------------------------
    def member_groups(self, user_id: str) -> set[str]:
        """Groups the user belongs to, expanding nested groups."""
        parents: dict[str, set[str]] = {}
        for g, members in self.groups.items():
            for m in members:
                parents.setdefault(m, set()).add(g)
        seen: set[str] = set()
        stack = [user_id]
        while stack:
            for g in parents.get(stack.pop(), ()):
                if g not in seen:
                    seen.add(g)
                    stack.append(g)
        return seen

    def group_members(self, group: str) -> set[str]:
        """Users in a group, expanding nested groups."""
        out: set[str] = set()
        seen: set[str] = set()
        stack = [group]
        while stack:
            g = stack.pop()
            if g in seen:
                continue
            seen.add(g)
            for m in self.groups.get(g, ()):
                if m in self.groups:
                    stack.append(m)
                elif m in self.users:
                    out.add(m)
        return out

    def active_roles(self, user_id: str) -> set[str]:
        return {r.role.lower() for r in self.roles.get(user_id, []) if r.status == "active"}

    def is_admin(self, user_id: str) -> bool:
        return any(r.is_privileged for r in self.roles.get(user_id, []))

    def is_break_glass(self, user_id: str) -> bool:
        return self.settings.break_glass.matches(self.users[user_id])

    def is_service(self, user_id: str) -> bool:
        u = self.users[user_id]
        if u.account_type in ("service", "shared"):
            return True
        return any(re.search(p, u.id, re.I) for p in SERVICE_PATTERNS)

    def days_since(self, d: date | None) -> int | None:
        return None if d is None else (self.settings.as_of - d).days
