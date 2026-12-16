"""URL pieces the per-component URLconfs are built from (settings.KUBEPOSTURE_COMPONENT)."""
from django.conf import settings
from django.contrib import admin
from django.contrib.auth import views as auth_views
from django.urls import include, path

from core.metrics.views import metrics_view
from core.views_auth import admin_login_view, login_view, password_change_view
from kubeposture.probes import healthz, readyz

admin.site.site_header = "KubePostureNG Admin"
admin.site.site_title = "KubePostureNG"
admin.site.index_title = "Security Posture"
admin.site.login = admin_login_view

probes = [
    path("healthz", healthz),
    path("readyz", readyz),
]
metrics = [path("metrics", metrics_view)]
# ingest and gate are reachable from outside the cluster: they serve /metrics only on the
# metrics port (METRICS_PORT, core.middleware.component), never on the app port.
metrics_on_its_port = metrics if settings.METRICS_PORT else []

people = [
    path("accounts/login/", login_view, name="login"),
    path("accounts/logout/", auth_views.LogoutView.as_view(), name="logout"),
    path("accounts/password_change/", password_change_view, name="password-change"),
    path("admin/", admin.site.urls),
]

# UI (must come last — root path lives here)
ui = [path("", include("core.urls_ui"))]
