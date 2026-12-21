"""Access from configuration: roles from a file (core.access), service accounts
from the identity sync, and Access pages that change nothing."""
from __future__ import annotations

import io
import re

import pytest
from django.contrib.auth.models import Group, User
from django.core.management import call_command
from django.core.management.base import CommandError
from django.urls import NoReverseMatch, reverse

from core import access, devtoken
from core.middleware.jwt_auth import _get_or_create_user
from core.models import TrustedIdentity
from core.trust import keys_source, provider, who

CONFIG = """
defaultRole: viewer
roles:
  admin: [Alice@Example.com]
  SecEngineer: [bob@example.com]
"""


@pytest.fixture(autouse=True)
def _fresh(db):
    call_command("setup_rbac", stdout=io.StringIO())
    access.reset()
    yield
    access.reset()


@pytest.fixture
def config(tmp_path, settings):
    def write(text: str = CONFIG):
        f = tmp_path / "access.yaml"
        f.write_text(text)
        settings.ACCESS_CONFIG_FILE = str(f)
        access.reset()
    write()
    return write


def _post_forms(body: str) -> list[str]:
    """The actions of every form on a page that can change something."""
    return re.findall(r'<form[^>]*method="post"[^>]*action="([^"]*)"', body)


SIGN_OUT_ONLY = ["/accounts/logout/"]


def _roles(user) -> set[str]:
    return set(user.groups.values_list("name", flat=True))


# ── The file ─────────────────────────────────────────────────────


def test_roles_come_from_the_file(config):
    assert access.managed()
    assert access.role_for("alice@example.com") == "admin"
    assert access.role_for("  BOB@example.com ") == "SecEngineer"
    assert access.role_for("someone@example.com") == "viewer"
    config("defaultRole: none\nroles: {admin: [alice@example.com]}\n")
    assert access.role_for("someone@example.com") is None
    assert access.role_for("alice@example.com") == "admin"


def test_no_file_means_roles_are_not_managed(settings):
    settings.ACCESS_CONFIG_FILE = ""
    assert not access.managed()
    user = User.objects.create_user("carol@example.com", email="carol@example.com")
    user.groups.add(Group.objects.get(name="admin"))
    assert access.apply(user) is None and _roles(user) == {"admin"}


@pytest.mark.parametrize("text", [
    "- a list\n",
    "defaultrole: viewer\n",
    "defaultRole: owner\n",
    "roles: {owner: [a@example.com]}\n",
    "roles: {admin: a@example.com}\n",
    "roles: {admin: ['']}\n",
    "roles: {admin: [a@example.com], viewer: [A@example.com]}\n",
], ids=["not a mapping", "unknown key", "unknown default", "unknown role", "not a list", "empty email", "listed twice"])
def test_a_bad_file_is_refused(config, text):
    config(text)
    with pytest.raises(access.AccessConfigError):
        access.config()
    with pytest.raises(CommandError):
        call_command("sync_access", stdout=io.StringIO())


def test_a_missing_file_is_an_error_not_an_open_door(settings, tmp_path):
    settings.ACCESS_CONFIG_FILE = str(tmp_path / "gone.yaml")
    with pytest.raises(access.AccessConfigError):
        access.managed()


# ── At login ─────────────────────────────────────────────────────


def test_a_new_user_gets_the_role_the_file_names(config):
    assert _roles(_get_or_create_user({"email": "alice@example.com"})) == {"admin"}
    assert _roles(_get_or_create_user({"email": "new@example.com"})) == {"viewer"}


def test_default_none_refuses_an_unlisted_user_and_creates_no_account(config):
    config("defaultRole: none\nroles: {admin: [alice@example.com]}\n")
    assert _get_or_create_user({"email": "stranger@example.com"}) is None
    assert not User.objects.filter(email="stranger@example.com").exists()
    assert _roles(_get_or_create_user({"email": "alice@example.com"})) == {"admin"}


def test_every_login_reapplies_the_role(config):
    user = _get_or_create_user({"email": "bob@example.com"})
    assert _roles(user) == {"SecEngineer"}
    config("roles: {admin: [bob@example.com]}\n")
    assert _roles(_get_or_create_user({"email": "bob@example.com"})) == {"admin"}
    config("defaultRole: none\n")
    user = _get_or_create_user({"email": "bob@example.com"})
    assert _roles(user) == set() and not user.is_active


def test_a_superuser_is_never_changed(config):
    root = User.objects.create_superuser("root", email="root@example.com", password="x")
    config("defaultRole: none\n")
    assert _get_or_create_user({"email": "root@example.com"}).is_active
    call_command("sync_access", stdout=io.StringIO())
    root.refresh_from_db()
    assert root.is_active and root.is_superuser


def test_without_a_file_a_new_user_is_a_viewer_and_known_users_keep_their_role(settings):
    settings.ACCESS_CONFIG_FILE = ""
    assert _roles(_get_or_create_user({"email": "new@example.com"})) == {"viewer"}
    known = User.objects.create_user("dan@example.com", email="dan@example.com")
    known.groups.add(Group.objects.get(name="admin"))
    assert _roles(_get_or_create_user({"email": "dan@example.com"})) == {"admin"}


# ── sync_access ──────────────────────────────────────────────────


def test_sync_access_applies_the_file_to_known_users(config):
    alice = User.objects.create_user("alice@example.com", email="alice@example.com")
    alice.groups.add(Group.objects.get(name="viewer"))
    bob = User.objects.create_user("bob", email="Bob@Example.com")
    bob.groups.add(Group.objects.get(name="admin"), Group.objects.get(name="viewer"))
    other = Group.objects.create(name="not-a-role")
    bob.groups.add(other)
    out = io.StringIO()
    call_command("sync_access", stdout=out)
    assert _roles(alice) == {"admin"}
    assert _roles(bob) == {"SecEngineer", "not-a-role"}, "one role; groups that are not roles are left alone"
    assert "alice@example.com: viewer -> admin" in out.getvalue()

    config("defaultRole: none\nroles: {admin: [alice@example.com]}\n")
    call_command("sync_access", stdout=io.StringIO())
    bob.refresh_from_db()
    assert not bob.is_active and _roles(bob) == {"not-a-role"}
    config()
    call_command("sync_access", stdout=io.StringIO())
    bob.refresh_from_db()
    assert not bob.is_active and "SecEngineer" in _roles(bob), "listed again: the role, but an admin reactivates"
    bob.is_active = True
    bob.save()
    call_command("sync_access", stdout=io.StringIO())
    bob.refresh_from_db()
    assert bob.is_active


def test_a_user_switched_off_in_the_admin_stays_out(config):
    """Every login applies the role: it must not undo an admin's deactivation."""
    user = _get_or_create_user({"email": "mallory@example.com"})
    user.is_active = False
    user.save()
    assert not _get_or_create_user({"email": "mallory@example.com"}).is_active
    call_command("sync_access", stdout=io.StringIO())
    user.refresh_from_db()
    assert not user.is_active


def test_a_user_cannot_take_a_role_by_changing_their_email(config, client):
    """Roles follow the email SSO created the account with, which its user cannot change."""
    zed = _get_or_create_user({"email": "zed@example.com"})
    client.force_login(zed)
    resp = client.post(reverse("profile"), {"first_name": "Z", "last_name": "", "email": "alice@example.com"})
    assert resp.status_code == 302
    zed.refresh_from_db()
    assert zed.email == "zed@example.com" and zed.first_name == "Z"
    assert 'name="email"' not in client.get(reverse("profile")).content.decode()

    # Even with the field changed by an admin, the role follows the SSO username.
    zed.email = "alice@example.com"
    zed.save()
    call_command("sync_access", stdout=io.StringIO())
    assert _roles(zed) == {"viewer"}
    alice = _get_or_create_user({"email": "alice@example.com"})
    assert alice.pk != zed.pk and _roles(alice) == {"admin"}, "alice gets her own account, not zed's"


def test_a_superuser_may_set_their_email(client):
    root = User.objects.create_superuser("root", email="root@example.com", password="x")
    client.force_login(root)
    client.post(reverse("profile"), {"first_name": "", "last_name": "", "email": "ops@example.com"})
    root.refresh_from_db()
    assert root.email == "ops@example.com"


def test_a_new_user_gets_a_role_even_without_its_group_row(config):
    Group.objects.filter(name="admin").delete()
    assert _roles(_get_or_create_user({"email": "alice@example.com"})) == {"admin"}


def test_sync_access_without_a_file_changes_nothing(settings):
    settings.ACCESS_CONFIG_FILE = ""
    user = User.objects.create_user("erin", email="erin@example.com")
    user.groups.add(Group.objects.get(name="admin"))
    out = io.StringIO()
    call_command("sync_access", stdout=out)
    assert _roles(user) == {"admin"} and "not managed" in out.getvalue()


# ── The pages change nothing ─────────────────────────────────────


@pytest.fixture
def admin_client(client):
    user = User.objects.create_user("group-admin", email="group-admin@example.com", password="x")
    user.groups.add(Group.objects.get(name="admin"))
    client.force_login(user)
    return client


def test_users_page_shows_role_and_where_it_comes_from(admin_client, config):
    listed = User.objects.create_user("alice@example.com", email="alice@example.com")
    access.apply(listed)
    unlisted = User.objects.create_user("zed@example.com", email="zed@example.com")
    access.apply(unlisted)
    User.objects.create_superuser("root", email="root@example.com", password="x")
    resp = admin_client.get(reverse("user-list"))
    assert resp.status_code == 200
    rows = {u.username: (u.roles, u.role_source) for u in resp.context["users"]}
    assert rows["alice@example.com"] == (["admin"], "listed")
    assert rows["zed@example.com"] == (["viewer"], "default")
    assert rows["root"][1] == "superuser"
    body = resp.content.decode()
    assert _post_forms(body) == SIGN_OUT_ONLY and "New user" not in body and ">Edit<" not in body


def test_users_page_says_when_nothing_is_configured_or_the_file_is_bad(admin_client, settings, config):
    settings.ACCESS_CONFIG_FILE = ""
    assert "No access configuration is set" in admin_client.get(reverse("user-list")).content.decode()
    config("defaultRole: owner\n")
    resp = admin_client.get(reverse("user-list"))
    assert resp.status_code == 200 and "does not load" in resp.content.decode()
    assert {u.role_source for u in resp.context["users"]} == {"error"}, "not 'set by hand' while logins fail"


def test_service_accounts_pages(admin_client):
    key = devtoken.new_key()
    eks = TrustedIdentity.objects.create(
        name="prod-importer", scope="ingest", issuer="https://oidc.eks.eu-west-1.amazonaws.com/id/ABC",
        audience="kubeposture", subject="system:serviceaccount:kubeposture-import:kubeposture-import", cluster="prod-1")
    gha = TrustedIdentity.objects.create(
        name="mirror", scope="gate", issuer="https://token.actions.githubusercontent.com", audience="kubeposture-gate",
        subject="repo:org/infra:environment:registry-mirror", claims={"repository": "org/infra"}, may_record=True)
    private = TrustedIdentity.objects.create(
        name="onprem", scope="ingest", issuer="https://kubernetes.default.svc", audience="kubeposture",
        subject="system:serviceaccount:a:b", cluster="onprem-1", jwks=devtoken.jwks(key), enabled=False)
    assert (provider(eks), provider(gha), provider(private)) == ("Kubernetes (EKS)", "GitHub Actions", "Kubernetes")
    assert keys_source(eks).startswith("Issuer discovery") and keys_source(private) == "Static keys in configuration (1)"

    resp = admin_client.get(reverse("identity-list"))
    body = resp.content.decode()
    assert resp.status_code == 200 and [i.name for i in resp.context["identities"]] == ["mirror", "onprem", "prod-importer"]
    assert "Writes cluster prod-1" in body and "Records verdicts" in body and "Disabled" in body
    assert _post_forms(body) == SIGN_OUT_ONLY
    assert [i.name for i in admin_client.get(reverse("identity-list"), {"api": "gate"}).context["identities"]] == ["mirror"]

    detail = admin_client.get(reverse("identity-detail", args=[gha.pk])).content.decode()
    assert "repo:org/infra:environment:registry-mirror" in detail and "repository" in detail and "org/infra" in detail
    assert _post_forms(detail) == SIGN_OUT_ONLY
    assert admin_client.get(reverse("identity-detail", args=[999999])).status_code == 404


@pytest.mark.parametrize("subject, claims, lines", [
    ("system:serviceaccount:kubeposture-import:kubeposture-import", {},
     ["ServiceAccount kubeposture-import/kubeposture-import"]),
    ("repo:org/infra:pull_request", {}, ["org/infra", "pull_request"]),
    ("repo:org@1/infra@2:ref:refs/heads/main",
     {"workflow_ref": "org/infra/.github/workflows/mirror.yml@refs/heads/main"},
     ["org/infra", "ref:refs/heads/main", "workflow mirror.yml"]),
    ("custom-subject", {}, ["custom-subject"]),
])
def test_who_names_the_caller(subject, claims, lines):
    assert who(TrustedIdentity(subject=subject, claims=claims)) == lines


def test_clusters_and_gates_pages_show_who_may_call(admin_client):
    from django.test import Client

    from core.models import Cluster

    seen = Cluster.objects.create(name="prod-1", environment="prod")
    other = Cluster.objects.create(name="dev-1", environment="dev")
    TrustedIdentity.objects.create(
        name="prod-importer", scope="ingest", cluster="prod-1", issuer="https://oidc.example/id/AAA",
        audience="kubeposture", subject="system:serviceaccount:kubeposture-import:kubeposture-import")
    TrustedIdentity.objects.create(
        name="new-importer", scope="ingest", cluster="not-imported-yet", issuer="https://oidc.example/id/BBB",
        audience="kubeposture", subject="system:serviceaccount:a:b")
    TrustedIdentity.objects.create(
        name="ci-main-job", scope="gate", may_record=True, issuer="https://token.actions.githubusercontent.com",
        audience="kubeposture-gate", subject="repo:org@1/infra@2:ref:refs/heads/main",
        claims={"workflow_ref": "org/infra/.github/workflows/mirror.yml@refs/heads/main"})

    viewer = User.objects.create_user("viewer", password="x")
    viewer.groups.add(Group.objects.get(name="viewer"))
    client = Client()
    client.force_login(viewer)
    # A cluster's page: its own importers, and no other's; no link to the admin-only detail.
    page = client.get(f"/clusters/{seen.pk}/").content.decode()
    assert "prod-importer" in page and "ServiceAccount kubeposture-import/kubeposture-import" in page
    assert "new-importer" not in page and "ci-main-job" not in page and "/access/service-accounts/" not in page
    assert "None: no importer may write this cluster." in client.get(f"/clusters/{other.pk}/").content.decode()
    # The Gates page: the CI callers, by repository, ref and workflow; not the importers.
    page = client.get("/gates/").content.decode()
    assert "ci-main-job" in page and "ref:refs/heads/main" in page and "workflow mirror.yml" in page
    assert "Records verdicts" in page and "prod-importer" not in page and _post_forms(page) == SIGN_OUT_ONLY

    page = admin_client.get(reverse("identity-list")).content.decode()
    assert f'<a href="/clusters/{seen.pk}/">prod-1</a>' in page  # its cluster has imported
    assert "not-imported-yet <span" in page and "(no import yet)" in page
    assert admin_client.get("/gates/").content.decode().count("/access/service-accounts/") >= 1


@pytest.mark.parametrize("name", ["user-create", "user-edit", "user-toggle-active", "token-list", "token-create",
                                  "token-regenerate", "token-delete"])
def test_no_route_changes_users_or_tokens(name):
    with pytest.raises(NoReverseMatch):
        reverse(name)
    with pytest.raises(NoReverseMatch):
        reverse(name, args=[1])


def test_old_urls_are_gone_and_the_tokens_page_redirects(admin_client):
    user = User.objects.create_user("victim", password="x")
    for url in ("/access/users/new/", f"/access/users/{user.pk}/edit/", f"/access/users/{user.pk}/toggle-active/",
                "/access/tokens/create/", "/access/tokens/1/regenerate/", "/access/tokens/1/delete/"):
        assert admin_client.post(url, {"role": "admin", "name": "t"}).status_code == 404, url
    resp = admin_client.get("/access/tokens/")
    assert resp.status_code == 302 and resp["Location"] == reverse("identity-list")
    user.refresh_from_db()
    assert user.is_active and not user.groups.exists()


def test_the_admin_site_cannot_change_identities(client):
    root = User.objects.create_superuser("root", password="x")
    identity = TrustedIdentity.objects.create(name="i", scope="gate", issuer="https://x", audience="a", subject="s")
    client.force_login(root)
    assert client.get("/admin/core/trustedidentity/").status_code == 200
    assert client.get("/admin/core/trustedidentity/add/").status_code == 403
    assert client.post(f"/admin/core/trustedidentity/{identity.pk}/change/", {"name": "x"}).status_code == 403
    assert client.post(f"/admin/core/trustedidentity/{identity.pk}/delete/", {"post": "yes"}).status_code == 403
    assert TrustedIdentity.objects.filter(name="i").exists()


# ── Ingest identities ────────────────────────────────────────────


def _pending(client, token, cluster):
    return client.get(f"/api/v1/imports/pending/?cluster={cluster}", HTTP_AUTHORIZATION=f"Bearer {token}")


def test_dev_ingest_token_needs_debug_and_its_token_works(client, settings):
    settings.DEBUG = False
    with pytest.raises(CommandError, match="DEBUG is off"):
        call_command("dev_ingest_token", stdout=io.StringIO())
    assert not TrustedIdentity.objects.exists()

    settings.DEBUG = True
    out = io.StringIO()
    call_command("dev_ingest_token", stdout=out)
    token = out.getvalue().strip().splitlines()[-1]
    assert _pending(client, token, "any-cluster").status_code == 200

    old = token
    out = io.StringIO()
    call_command("dev_ingest_token", stdout=out)
    assert _pending(client, old, "any-cluster").status_code in (401, 403), "a new key replaces the old one"
    assert TrustedIdentity.objects.count() == 1



def test_dev_gate_token_records(client, settings):
    settings.DEBUG = True
    out = io.StringIO()
    call_command("dev_ingest_token", "--gate", stdout=out)
    token = out.getvalue().strip().splitlines()[-1]
    r = client.get("/api/v1/gate/config", HTTP_AUTHORIZATION=f"Bearer {token}")
    assert r.status_code == 200, r.content
    assert TrustedIdentity.objects.get(name="dev-gate").may_record
    assert _pending(client, token, "any").status_code in (401, 403), "not an ingest token"

def test_an_identity_bound_to_one_cluster_writes_no_other(client):
    key = devtoken.new_key()
    devtoken.trust(key, name="one", cluster="c-1")
    token = devtoken.sign(key)
    assert _pending(client, token, "c-1").status_code == 200
    assert _pending(client, token, "c-2").status_code == 403


def test_the_identity_sync_removes_a_dev_identity(client, tmp_path):
    key = devtoken.new_key()
    devtoken.trust(key)
    token = devtoken.sign(key)
    assert _pending(client, token, "c").status_code == 200
    f = tmp_path / "ids.yaml"
    f.write_text("[]\n")
    call_command("sync_trusted_identities", str(f), stdout=io.StringIO())
    assert _pending(client, token, "c").status_code in (401, 403)
