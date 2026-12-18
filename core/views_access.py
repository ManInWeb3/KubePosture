"""Access (admin only): who may use KubePosture, read-only.

Users and their roles come from the access configuration (`core.access`),
service accounts (OIDC workload identities) from `trustedIdentities`
(`sync_trusted_identities`). Both are declared in the deployment's
configuration; these pages show what is in force and change nothing.
"""
from __future__ import annotations

from django.contrib.auth.mixins import LoginRequiredMixin
from django.contrib.auth.models import User
from django.core.paginator import Paginator
from django.db.models import Q
from django.http import HttpResponseForbidden
from django.shortcuts import get_object_or_404, render
from django.views import View

from core import access, trust
from core.models import TrustedIdentity
from core.templatetags.access_tags import is_admin


class AdminRequiredMixin(LoginRequiredMixin):
    """Login + `admin` role required. Returns 403 for non-admins."""

    def dispatch(self, request, *args, **kwargs):
        if not request.user.is_authenticated:
            return self.handle_no_permission()
        if not is_admin(request.user):
            return HttpResponseForbidden("Admin role required")
        return super().dispatch(request, *args, **kwargs)


_SOURCES = {
    "listed": "Listed in the access configuration",
    "default": "The configuration's default role",
    "superuser": "Superuser (break-glass), not managed by configuration",
    "unmanaged": "No access configuration: set by hand",
    "error": "The access configuration does not load: single sign-on logins are refused until it is fixed",
}


def _managed() -> tuple[bool, str]:
    """(roles come from configuration, the error if its file does not load)."""
    try:
        return access.managed(), ""
    except access.AccessConfigError as exc:
        return False, str(exc)


class UserListView(AdminRequiredMixin, View):
    """`/access/users/`: every user with role, where the role comes from, and status."""

    template_name = "users/list.html"

    def get(self, request):
        search = (request.GET.get("search") or "").strip()
        role = (request.GET.get("role") or "").strip()

        qs = User.objects.prefetch_related("groups").order_by("username")
        if search:
            qs = qs.filter(
                Q(username__icontains=search)
                | Q(email__icontains=search)
                | Q(first_name__icontains=search)
                | Q(last_name__icontains=search)
            )
        if role in access.ROLES:
            qs = qs.filter(groups__name=role)

        managed, error = _managed()
        page = Paginator(qs, 25).get_page(request.GET.get("page", 1))
        for u in page:
            u.roles = [g.name for g in u.groups.all() if g.name in access.ROLES]
            u.role_source = ("superuser" if u.is_superuser else "error") if error else access.source_of(u)
            u.role_source_title = _SOURCES[u.role_source]
        return render(request, self.template_name, {
            "users": page,
            "page_obj": page,
            "roles": access.ROLES,
            "managed": managed,
            "config_error": error,
            "default_role": (access.config()["default"] or access.NONE) if managed else "",
            "nav": "access",
            "settings_tab": "users",
        })


class IdentityListView(AdminRequiredMixin, View):
    """`/access/service-accounts/`: the OIDC identities of importers and CI pipelines."""

    def get(self, request):
        scope = (request.GET.get("api") or "").strip()
        if scope not in TrustedIdentity.Scope.values:
            scope = ""
        return render(request, "settings/identities.html", {
            "identities": trust.rows(scope),
            "scope": scope,
            "nav": "access",
            "settings_tab": "identities",
        })


class IdentityDetailView(AdminRequiredMixin, View):
    """`/access/service-accounts/<pk>/`: one identity, every field that decides a match."""

    def get(self, request, pk):
        identity = trust.decorate(get_object_or_404(TrustedIdentity, pk=pk))
        return render(request, "settings/identity.html", {
            "identity": identity,
            "claims": sorted((identity.claims or {}).items()),
            "nav": "access",
            "settings_tab": "identities",
        })
