"""Who has which role, from configuration: `ACCESS_CONFIG_FILE`, a ConfigMap of the
chart's `access` value. Never edited in the UI: a change is a change to the file.

    defaultRole: viewer            # an SSO user the file does not list; none = refused
    roles:
      admin: [alice@example.com]
      SecEngineer: [bob@example.com]

A user has exactly one role. With a file set, the role is applied at every SSO login
(`core.middleware.jwt_auth`) and by `manage.py sync_access`; a user whose role is
`none` is deactivated and cannot log in, and listing them again does not reactivate
the account (an admin does, in /admin/). Superusers are never touched: they are the
break-glass accounts.
With no file, roles stay as they are and a new SSO user becomes a viewer.
"""
from __future__ import annotations

import os
import threading

import yaml
from django.conf import settings
from django.contrib.auth.models import Group

ROLES = ("viewer", "SecEngineer", "admin")
NONE = "none"
DEFAULTS: dict = {"defaultRole": "viewer", "roles": {}}


class AccessConfigError(ValueError):
    pass


def validate(raw) -> dict:
    """{"default": role or None, "by_email": {lowercased email: role}}."""
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise AccessConfigError("a mapping at the top")
    unknown = set(raw) - set(DEFAULTS)
    if unknown:
        raise AccessConfigError(f"unknown keys {sorted(unknown)}")
    default = raw.get("defaultRole", DEFAULTS["defaultRole"])
    if default not in (*ROLES, NONE):
        raise AccessConfigError(f"defaultRole: one of {[*ROLES, NONE]}")
    roles = raw.get("roles") or {}
    if not isinstance(roles, dict):
        raise AccessConfigError("roles: a mapping of role to a list of emails")
    by_email: dict[str, str] = {}
    for role, emails in roles.items():
        if role not in ROLES:
            raise AccessConfigError(f"roles.{role}: not a role, one of {list(ROLES)}")
        if not isinstance(emails, list):
            raise AccessConfigError(f"roles.{role}: a list of emails")
        for email in emails:
            if not isinstance(email, str) or not email.strip():
                raise AccessConfigError(f"roles.{role}: an email is empty or not a string")
            key = email.strip().lower()
            if key in by_email:
                raise AccessConfigError(f"{key}: listed twice ({by_email[key]} and {role})")
            by_email[key] = role
    return {"default": None if default == NONE else default, "by_email": by_email}


class _Loader:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._key: tuple | None = None
        self._cfg: dict | None = None

    def get(self) -> dict | None:
        path = getattr(settings, "ACCESS_CONFIG_FILE", "") or ""
        if not path:
            return None
        if not os.path.exists(path):
            raise AccessConfigError(f"ACCESS_CONFIG_FILE {path}: not found")
        key = (path, os.path.getmtime(path))
        with self._lock:
            if self._cfg is not None and self._key == key:
                return self._cfg
        with open(path, encoding="utf-8") as fh:
            try:
                cfg = validate(yaml.safe_load(fh))
            except AccessConfigError as exc:
                raise AccessConfigError(f"{path}: {exc}") from None
        with self._lock:
            self._key, self._cfg = key, cfg
        return cfg

    def reset(self) -> None:
        with self._lock:
            self._key, self._cfg = None, None


_loader = _Loader()


def config() -> dict | None:
    """The validated file, or None when roles are not managed by configuration."""
    return _loader.get()


def reset() -> None:
    _loader.reset()


def managed() -> bool:
    return config() is not None


def role_for(email: str) -> str | None:
    """The role the file gives `email`; None = no access. Only meaningful when `managed()`."""
    cfg = config() or validate(None)
    return cfg["by_email"].get((email or "").strip().lower(), cfg["default"])


def source_of(user) -> str:
    """Where a user's role comes from: superuser | listed | default | unmanaged."""
    if user.is_superuser:
        return "superuser"
    cfg = config()
    if cfg is None:
        return "unmanaged"
    return "listed" if _email(user) in cfg["by_email"] else "default"


def _email(user) -> str:
    """The identity a role is looked up by: the username SSO created the account with (the
    JWT's email). The editable email field counts only for accounts whose username is not
    an email, and users cannot change their own email (core.views_ui.ProfileView)."""
    username = (user.username or "").strip()
    return (username if "@" in username else (user.email or username)).strip().lower()


def apply(user) -> str | None:
    """Give `user` the one role the file names and return it. A user the file gives no
    role is deactivated; a deactivated user is never turned back on here (an admin may
    have switched them off: that is done again by hand). Writes only what differs.
    Superusers and unmanaged setups: no change."""
    if user.is_superuser or not managed():
        return None
    role = role_for(_email(user))
    current = set(user.groups.filter(name__in=ROLES).values_list("name", flat=True))
    wanted = {role} if role else set()
    if current != wanted:
        user.groups.remove(*Group.objects.filter(name__in=current - wanted))
        if role:
            user.groups.add(Group.objects.get_or_create(name=role)[0])
    if role is None and user.is_active:
        user.is_active = False
        user.save(update_fields=["is_active"])
    return role
