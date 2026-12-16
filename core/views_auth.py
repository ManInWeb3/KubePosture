"""Password login, gated by settings.PASSWORD_LOGIN (on | loopback | off)."""
from __future__ import annotations

from django.conf import settings
from django.contrib.auth import views as auth_views
from django.shortcuts import render

_LOOPBACK = ("127.0.0.1", "::1")


def password_login_allowed(request) -> bool:
    mode = getattr(settings, "PASSWORD_LOGIN", "on")
    if mode == "on":
        return True
    if mode == "off":
        return False
    return request.META.get("REMOTE_ADDR") in _LOOPBACK and not request.META.get("HTTP_X_FORWARDED_FOR")


def _sso_only(request):
    return render(request, "auth/sso_only.html", status=403 if request.method == "POST" else 200)


_login = auth_views.LoginView.as_view(template_name="auth/login.html")
_password_change = auth_views.PasswordChangeView.as_view(
    template_name="auth/password_change.html", success_url="/profile/",
)


def login_view(request, *args, **kwargs):
    if not password_login_allowed(request):
        return _sso_only(request)
    return _login(request, *args, **kwargs)


def admin_login_view(request, extra_context=None):
    """admin.site.login: the admin's own form only where password login is allowed."""
    from django.contrib import admin

    if not password_login_allowed(request):
        return _sso_only(request)
    return admin.AdminSite.login(admin.site, request, extra_context)


def password_change_view(request, *args, **kwargs):
    if not password_login_allowed(request):
        return _sso_only(request)
    return _password_change(request, *args, **kwargs)
