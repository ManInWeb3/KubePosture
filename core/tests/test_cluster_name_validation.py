"""Clusters are auto-registered from the importer payload (`require_cluster`).
The name ends up in URLs, attributes and log lines, so only DNS-style
names are registered; an existing row keeps working whatever its name."""
from __future__ import annotations

import pytest

from core.api.auth import generate_token
from core.models import Cluster, IngestToken


@pytest.fixture
def token(db) -> str:
    plain, hashed = generate_token()
    IngestToken.objects.create(name="t", token_hash=hashed)
    return plain


def _metadata(client, token, name):
    return client.post("/api/v1/cluster-metadata/sync/", {"cluster": name, "k8s_version": "v1.31"},
                       content_type="application/json", HTTP_AUTHORIZATION=f"Bearer {token}")


@pytest.mark.parametrize("name", [
    "mgmt", "azure-prod-japaneast-aisyc", "webapps-fra1-do", "startaleapp-prd-usw2-eks",
    "c-http", "cluster.a", "Cluster_B",
])
def test_names_in_use_are_registered(client, token, name):
    assert _metadata(client, token, name).status_code == 200
    assert Cluster.objects.filter(name=name).exists()


@pytest.mark.parametrize("name", [
    "x');alert(1);//", "<b>x</b>", "a b", "a/b", "a&b", "-leading", "a" * 254, "аpi",
])
def test_unsafe_names_are_rejected_and_not_registered(client, token, name):
    resp = _metadata(client, token, name)
    assert resp.status_code == 400, resp.content
    assert not Cluster.objects.filter(name=name).exists()


def test_an_existing_cluster_with_an_old_style_name_still_ingests(client, token):
    Cluster.objects.create(name="legacy name", environment="dev")
    assert _metadata(client, token, "legacy name").status_code == 200
