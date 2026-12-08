"""FindingAction rows are append-only (revocation writes `revoked_at`) and
record who acted. The Django admin must keep both properties."""
from __future__ import annotations

import pytest
from django.contrib.admin.sites import site
from django.contrib.auth.models import User
from django.test import RequestFactory

from core.models import FindingAction


@pytest.fixture
def su(db):
    return User.objects.create_superuser(username="root", password="x")


def _request(user):
    req = RequestFactory().post("/")
    req.user = user
    return req


def test_admin_add_records_the_acting_user(su):
    ma = site._registry[FindingAction]
    obj = FindingAction(action_type="acknowledge", vuln_id="CVE-1", reason="r")
    ma.save_model(_request(su), obj, form=None, change=False)
    obj.refresh_from_db()
    assert obj.actor == su


def test_admin_cannot_delete_or_rewrite_an_action(su):
    ma = site._registry[FindingAction]
    obj = FindingAction.objects.create(action_type="acknowledge", vuln_id="CVE-1", reason="r",
                                       actor=su)
    req = _request(su)
    assert not ma.has_delete_permission(req, obj)
    readonly = set(ma.get_readonly_fields(req, obj))
    editable = {f.name for f in FindingAction._meta.concrete_fields} - readonly - {"id"}
    assert editable == {"revoked_at"}, "only revocation may change an existing row"


def test_admin_cannot_unrevoke(su):
    from django.utils import timezone
    ma = site._registry[FindingAction]
    obj = FindingAction.objects.create(action_type="acknowledge", vuln_id="CVE-1", reason="r",
                                       actor=su, revoked_at=timezone.now())
    assert "revoked_at" in ma.get_readonly_fields(_request(su), obj)


def test_admin_pages_render(client, su):
    obj = FindingAction.objects.create(action_type="acknowledge", vuln_id="CVE-1", reason="r",
                                       actor=su)
    client.force_login(su)
    assert client.get("/admin/core/findingaction/add/").status_code == 200
    page = client.get(f"/admin/core/findingaction/{obj.pk}/change/")
    assert page.status_code == 200
    assert b'name="revoked_at' in page.content
    assert b'name="reason"' not in page.content
