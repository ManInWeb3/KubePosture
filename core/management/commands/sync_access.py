"""Apply the access configuration (`core.access`) to the users that exist.

Each user gets the one role the file names; a user it gives no role is
deactivated, which also ends their open sessions, and stays so until an admin
reactivates them in /admin/. Superusers are left alone.
Logins apply the same rule, so this only matters for users already known.
With no file there is nothing to do.

Usage: manage.py sync_access
"""
from __future__ import annotations

from django.contrib.auth.models import User
from django.core.management.base import CommandError
from django.db import transaction

from core import access
from core.management.base import KubePostureCommand


class Command(KubePostureCommand):
    help = "Give every user the role the access configuration names."

    def handle(self, *args, **options):
        try:
            managed = access.managed()
        except access.AccessConfigError as exc:
            raise CommandError(str(exc)) from None
        if not managed:
            self.stdout.write("ACCESS_CONFIG_FILE is not set: roles are not managed by configuration")
            return
        with transaction.atomic():
            for user in User.objects.filter(is_superuser=False).order_by("username"):
                before = (sorted(user.groups.filter(name__in=access.ROLES).values_list("name", flat=True)), user.is_active)
                role = access.apply(user)
                after = ([role] if role else [], user.is_active)
                if before != after:
                    self.stdout.write(f"{user.username}: {', '.join(before[0]) or 'no role'} -> {role or 'no access'}")
