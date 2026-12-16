"""KubePostureNG API URL routing: every API (KUBEPOSTURE_COMPONENT=all)."""
from django.conf import settings
from django.urls import path

from core.api import testing_views
from core.api.urls_gate import urlpatterns as gate
from core.api.urls_ingest import urlpatterns as ingest
from core.api.urls_read import urlpatterns as read

urlpatterns = [*ingest, *read, *gate]

# Test harness endpoints — only routed when the flag is on. The view
# itself also checks the flag, so adding the route in production is
# safe; we still suppress the route here to keep the URL surface tight.
if getattr(settings, "TESTING_HARNESS_ENABLED", False):
    urlpatterns += [
        path("testing/reset/", testing_views.reset),
        path("testing/load_scenario/", testing_views.load_scenario),
    ]
