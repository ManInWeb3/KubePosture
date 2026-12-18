"""Mirror gate pages: the gates configuration (read-only), candidate releases,
and deciding a blocked candidate's units. docs/gate.md."""
from __future__ import annotations

import json

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin
from django.http import Http404
from django.shortcuts import redirect, render
from django.utils.http import url_has_allowed_host_and_scheme
from django.views import View

from core import gates, trust
from core.cve import candidates, decisions
from core.cve.decisions import DecisionError
from core.models import CandidateRelease, UnitDecision
from core.urgency import SCORER_VERSION


class GatesView(LoginRequiredMixin, View):
    def get(self, request):
        return render(request, "gates/index.html", {
            "nav": "gates",
            "config": json.dumps(gates.config(), indent=2, sort_keys=True),
            "config_hash": gates.config_hash(),
            "config_file": getattr(settings, "GATES_CONFIG_FILE", "") or "(built-in defaults)",
            "scorer_version": SCORER_VERSION,
            "pending": candidates.pending_approvals(),
            "callers": trust.rows("gate"),
            "can_decide": decisions.can_decide(request.user),
        })


class CandidateListView(LoginRequiredMixin, View):
    def get(self, request):
        state = request.GET.get("state") or ""
        if state and state not in CandidateRelease.State.values:
            state = ""
        return render(request, "gates/candidates.html", {
            "nav": "gates", "state": state, "states": CandidateRelease.State.values,
            "rows": candidates.listing(state or None, 200),
        })


class CandidateDetailView(LoginRequiredMixin, View):
    def get(self, request, pk: int):
        data = candidates.detail(pk)
        if data is None:
            raise Http404
        return render(request, "gates/candidate.html", {
            "nav": "gates", "c": data, "can_decide": decisions.can_decide(request.user),
            "statuses": UnitDecision.Status.values,
        })

    def post(self, request, pk: int):
        """Decide the selected units of this candidate, scoped to its repositories."""
        try:
            made = decisions.decide(
                request.user, request.POST.getlist("units"), request.POST.get("status"),
                request.POST.get("expires"), request.POST.get("reason") or "", release_id=pk,
            )["made"]
        except DecisionError as exc:
            messages.error(request, str(exc))
            return redirect("gates-candidate", pk=pk)
        pending = [d.unit_key for d in made if d.needs_approval]
        messages.success(request, f"Decided {len(made)} unit(s)."
                         + (f" Waiting for a second approver: {', '.join(pending)}." if pending else ""))
        return redirect("gates-candidate", pk=pk)


class DecisionApproveView(LoginRequiredMixin, View):
    def post(self, request, pk: int):
        d = UnitDecision.objects.filter(pk=pk).first()
        if d is None:
            raise Http404
        back = request.POST.get("next") or ""
        try:
            decisions.approve(d, request.user)
            messages.success(request, f"Approved {d.unit_key}.")
        except DecisionError as exc:
            messages.error(request, str(exc))
        if url_has_allowed_host_and_scheme(back, allowed_hosts={request.get_host()}, require_https=request.is_secure()):
            return redirect(back)
        return redirect("gates")
