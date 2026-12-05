"""Read and write an offline tenant export folder.

Folder layout (only users.* is required):

  users.csv | users.json   user export, columns set by the profile
  groups.csv               group,member        (member may be a group: nesting)
  roles.csv                user,role,status,privileged
  signins.csv              user,last_sign_in,last_interactive_sign_in,legacy_auth_count
  methods.csv              user,method         (one row per registered method)
  policies.json            {"policies": [...]} simplified conditional-access policies
  tenant.json              optional: as_of, profile, stale_days, bg_recent_days, break_glass
"""

from __future__ import annotations

import csv
import json
from datetime import date, datetime
from pathlib import Path

from . import methods as m
from .model import BreakGlassRule, RoleAssignment, Settings, SignIn, Tenant, User
from .profiles import account_type_out, alias_map, load_profile, vendor_name


def parse_date(value) -> date | None:
    if value in (None, ""):
        return None
    if isinstance(value, date):
        return value
    s = str(value).strip()
    if not s or s.lower() in ("never", "null", "none", "-"):
        return None
    try:
        return date.fromisoformat(s[:10])
    except ValueError:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).date()


def _truthy(value) -> bool:
    return str(value).strip().lower() in ("true", "1", "yes", "y")


def _read_csv(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8-sig") as fh:
        return [{(k or "").strip(): (v or "").strip() for k, v in row.items()} for row in csv.DictReader(fh)]


def _read_users(folder: Path) -> list[dict]:
    if (folder / "users.json").is_file():
        data = json.loads((folder / "users.json").read_text(encoding="utf-8"))
        return data["users"] if isinstance(data, dict) else data
    if (folder / "users.csv").is_file():
        return _read_csv(folder / "users.csv")
    raise FileNotFoundError(f"no users.csv or users.json in {folder}")


def map_user(row: dict, profile: dict) -> User:
    cols = profile["users"]

    def get(field: str):
        return row.get(cols.get(field, field), "")

    uid = str(get("id")).strip()
    if not uid:
        raise ValueError(f"user row without id column {cols.get('id')!r}: {row}")
    enabled_raw = get("enabled")
    enabled = (
        enabled_raw
        if isinstance(enabled_raw, bool)
        else (str(enabled_raw).strip().lower() in profile["enabled_values"] if enabled_raw != "" else True)
    )
    utype = str(get("user_type")).strip().lower()
    acct = str(get("account_type")).strip().lower()
    tags_raw = get("tags")
    if isinstance(tags_raw, list):
        tags = frozenset(str(t).strip() for t in tags_raw if str(t).strip())
    else:
        tags = frozenset(t.strip() for t in str(tags_raw).split(profile["tag_separator"]) if t.strip())
    return User(
        id=uid,
        display_name=str(get("display_name")),
        enabled=enabled,
        user_type="guest" if utype in profile["guest_values"] else "member",
        account_type=profile["account_type_map"].get(acct, "user") if acct else "user",
        tags=tags,
        created=parse_date(get("created")),
    )


def load_tenant(folder: str | Path, profile=None, **overrides) -> Tenant:
    folder = Path(folder)
    manifest = {}
    if (folder / "tenant.json").is_file():
        manifest = json.loads((folder / "tenant.json").read_text(encoding="utf-8"))
    prof = load_profile(profile or manifest.get("profile"))
    aliases = alias_map(prof)
    warnings: list[str] = []

    users: dict[str, User] = {}
    for row in _read_users(folder):
        u = map_user(row, prof)
        if u.id in users:
            warnings.append(f"duplicate user id {u.id}; later row wins")
        users[u.id] = u

    def known(uid: str, source: str) -> bool:
        if uid in users:
            return True
        warnings.append(f"{source}: unknown user {uid!r} ignored")
        return False

    groups: dict[str, set[str]] = {}
    if (folder / "groups.csv").is_file():
        for r in _read_csv(folder / "groups.csv"):
            groups.setdefault(r["group"], set()).add(r["member"])

    roles: dict[str, list[RoleAssignment]] = {}
    if (folder / "roles.csv").is_file():
        for r in _read_csv(folder / "roles.csv"):
            if known(r["user"], "roles.csv"):
                priv = r.get("privileged", "")
                roles.setdefault(r["user"], []).append(
                    RoleAssignment(
                        role=r["role"],
                        status=(r.get("status") or "active").lower(),
                        privileged=None if priv == "" else _truthy(priv),
                    )
                )

    signins: dict[str, SignIn] = {}
    if (folder / "signins.csv").is_file():
        for r in _read_csv(folder / "signins.csv"):
            if known(r["user"], "signins.csv"):
                signins[r["user"]] = SignIn(
                    last_sign_in=parse_date(r.get("last_sign_in")),
                    last_interactive=parse_date(r.get("last_interactive_sign_in")),
                    legacy_auth_count=int(r.get("legacy_auth_count") or 0),
                )

    meths: dict[str, set[str]] = {}
    if (folder / "methods.csv").is_file():
        for r in _read_csv(folder / "methods.csv"):
            if known(r["user"], "methods.csv"):
                name = m.normalize(r["method"], aliases)
                if m.classify(name) == "unknown":
                    warnings.append(f"methods.csv: unrecognized method {r['method']!r} for {r['user']}")
                meths.setdefault(r["user"], set()).add(name)

    policies: list[dict] = []
    if (folder / "policies.json").is_file():
        data = json.loads((folder / "policies.json").read_text(encoding="utf-8"))
        policies = data["policies"] if isinstance(data, dict) else data

    bg = manifest.get("break_glass", {})
    settings = Settings(
        as_of=parse_date(overrides.get("as_of") or manifest.get("as_of")) or date.today(),
        stale_days=int(overrides.get("stale_days") or manifest.get("stale_days") or 90),
        bg_recent_days=int(overrides.get("bg_recent_days") or manifest.get("bg_recent_days") or 7),
        break_glass=BreakGlassRule(
            tag=bg.get("tag", BreakGlassRule.tag),
            name_patterns=tuple(bg.get("name_patterns", BreakGlassRule().name_patterns)),
        ),
    )
    return Tenant(users, groups, roles, signins, meths, policies, settings, warnings)


def _write_csv(path: Path, header: list[str], rows: list[list]) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(header)
        w.writerows(rows)


def _iso(d: date | None) -> str:
    return d.isoformat() if d else ""


def write_tenant(t: Tenant, folder: str | Path, profile=None) -> Path:
    """Write a tenant as an export folder in the given profile's format."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    prof = load_profile(profile)
    cols = prof["users"]
    on, off = prof.get("enabled_value", "true"), prof.get("disabled_value", "false")
    _write_csv(
        folder / "users.csv",
        [cols[f] for f in ("id", "display_name", "enabled", "user_type", "account_type", "tags", "created")],
        [
            [
                u.id,
                u.display_name,
                on if u.enabled else off,
                "Guest" if u.is_guest else "Member",
                account_type_out(prof, u.account_type),
                prof["tag_separator"].join(sorted(u.tags)),
                _iso(u.created),
            ]
            for u in t.users.values()
        ],
    )
    _write_csv(folder / "groups.csv", ["group", "member"],
               [[g, mm] for g, ms in sorted(t.groups.items()) for mm in sorted(ms)])
    _write_csv(
        folder / "roles.csv",
        ["user", "role", "status", "privileged"],
        [[u, r.role, r.status, "" if r.privileged is None else str(r.privileged).lower()]
         for u, rs in t.roles.items() for r in rs],
    )
    _write_csv(
        folder / "signins.csv",
        ["user", "last_sign_in", "last_interactive_sign_in", "legacy_auth_count"],
        [[u, _iso(s.last_sign_in), _iso(s.last_interactive), s.legacy_auth_count] for u, s in t.signins.items()],
    )
    _write_csv(folder / "methods.csv", ["user", "method"],
               [[u, vendor_name(prof, mm)] for u, ms in t.methods.items() for mm in sorted(ms)])
    (folder / "policies.json").write_text(json.dumps({"policies": t.policies}, indent=2) + "\n", encoding="utf-8")
    s = t.settings
    manifest = {
        "as_of": s.as_of.isoformat(),
        "profile": prof["name"],
        "stale_days": s.stale_days,
        "bg_recent_days": s.bg_recent_days,
        "break_glass": {"tag": s.break_glass.tag, "name_patterns": list(s.break_glass.name_patterns)},
        "note": "Synthetic tenant generated by mfa-audit. Every name and domain is made up.",
    }
    (folder / "tenant.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return folder
