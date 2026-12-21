"""Gate pages: the policy in force (read-only), candidate releases, sources, quarantine and
proposals. Every change is a pull request to the policy repository; the pages give the
paste-ready YAML. docs/gate.md, docs/supply-chain-policy.md."""
from __future__ import annotations

import json

from django.conf import settings
from django.contrib.auth.mixins import LoginRequiredMixin
from django.http import Http404
from django.shortcuts import render
from django.views import View

from core import gates, policy_pages, trust
from core.cve import candidates
from core.models import CandidateRelease
from core.urgency import SCORER_VERSION


class GatesView(LoginRequiredMixin, View):
    def get(self, request):
        return render(request, "gates/index.html", {
            "nav": "gates", "policy": policy_pages.summary(),
            "config": json.dumps(gates.config(), indent=2, sort_keys=True),
            "config_hash": gates.config_hash(),
            "config_file": getattr(settings, "GATES_CONFIG_FILE", "") or "(built-in defaults)",
            "scorer_version": SCORER_VERSION,
            "callers": trust.rows("gate"),
        })


class CandidateListView(LoginRequiredMixin, View):
    def get(self, request):
        state = request.GET.get("state") or ""
        if state and state not in CandidateRelease.State.values:
            state = ""
        return render(request, "gates/candidates.html", {
            "nav": "gates", "state": state, "states": CandidateRelease.State.values,
            "rows": candidates.listing(state or None, 200), "policy": policy_pages.summary(),
        })


class CandidateDetailView(LoginRequiredMixin, View):
    def get(self, request, pk: int):
        data = candidates.detail(pk)
        if data is None:
            raise Http404
        return render(request, "gates/candidate.html", {
            "nav": "gates", "c": data, "paste": policy_pages.candidate_yaml(pk), "policy": policy_pages.summary(),
        })


class SourcesView(LoginRequiredMixin, View):
    def get(self, request):
        return render(request, "gates/sources.html", {"nav": "gates", "policy": policy_pages.summary(),
                                                      **policy_pages.sources_page()})


class QuarantineView(LoginRequiredMixin, View):
    def get(self, request):
        return render(request, "gates/quarantine.html", {"nav": "gates", "policy": policy_pages.summary(),
                                                         **policy_pages.quarantine_page()})


class ProposalsView(LoginRequiredMixin, View):
    def get(self, request):
        return render(request, "gates/proposals.html", {"nav": "gates", "policy": policy_pages.summary(),
                                                        **policy_pages.proposals_page()})
