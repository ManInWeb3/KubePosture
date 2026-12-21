"""Gate routes (bearer: a CI job's workload identity). docs/gate.md."""
from django.urls import path

from core.api import views_gate

urlpatterns = [
    path("gate/config", views_gate.gate_config),
    path("gate/evaluate/", views_gate.gate_evaluate),
    path("gate/pushed/", views_gate.gate_pushed),
    path("gate/check/", views_gate.gate_check),
    path("gate/report/", views_gate.gate_report),
]
