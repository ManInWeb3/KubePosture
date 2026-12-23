"""Gate routes (bearer: a CI job's workload identity). docs/gate.md, docs/supply-chain-policy.md."""
from django.urls import path

from core.api import views_gate, views_policy

urlpatterns = [
    path("gate/config", views_gate.gate_config),
    path("gate/evaluate/", views_gate.gate_evaluate),
    path("gate/pushed/", views_gate.gate_pushed),
    path("gate/check/", views_gate.gate_check),
    path("gate/report/", views_gate.gate_report),
    # The policy repository's workflow, push mode (docs/supply-chain-policy.md).
    path("gate/policy/snapshot/", views_policy.policy_snapshot),
    path("gate/policy/proposals/", views_policy.policy_proposals),
]
