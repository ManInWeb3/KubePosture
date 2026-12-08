"""Template values must not land inside inline JavaScript.

HTML auto-escaping turns `'` into `&#x27;`, but the browser decodes the
attribute before running it as JS, so `onclick="confirm('{{ name }}')"`
still executes a name like `x');alert(1);//`. Values go into `data-`
attributes; static/js/kubeposture.js reads them.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest
from django.conf import settings
from django.contrib.auth.models import Group, User
from django.urls import reverse

from core.constants import Environment
from core.models import Cluster, Namespace, Workload

TEMPLATE_DIR = Path(settings.BASE_DIR) / "templates"

# on*= handlers, hx-on*, hx-vals / hx-headers (JS/JSON), Alpine-style x-*/@*.
_JS_ATTR = re.compile(
    r"""\s(on[a-z]+|hx-on[:\w-]*|hx-vals|hx-headers|x-[\w:-]+|@[\w.-]+)\s*=\s*("[^"]*"|'[^']*')""",
    re.S | re.I,
)
# HTML tag and attribute names are case-insensitive. A browser ends a script
# at `</script` + whitespace, `/` or `>` and ignores the rest up to `>`
# (`</script\t\n bar>`); an unclosed script runs to the end of the file.
_SCRIPT = re.compile(r"<script\b[^>]*>(.*?)(?:</script(?:[\s/][^>]*)?>|\Z)", re.S | re.I)
# Literal ids passed by `{% include ... with hx_target="..." %}`; never user data.
_ALLOWED = {("hx-headers", "{{ hx_target }}")}


def _scan(name: str, text: str) -> list[str]:
    out = []
    for m in _JS_ATTR.finditer(text):
        attr = m.group(1).lower()
        for var in re.findall(r"{{.*?}}", m.group(2)):
            if (attr, var) not in _ALLOWED:
                line = text[:m.start()].count("\n") + 1
                out.append(f"{name}:{line} {attr} {var}")
    for m in _SCRIPT.finditer(text):
        if "{{" in m.group(1):
            line = text[:m.start()].count("\n") + 1
            out.append(f"{name}:{line} <script> {{{{ … }}}}")
    return out


def test_no_template_value_inside_inline_js():
    offenders = []
    for path in sorted(TEMPLATE_DIR.rglob("*.html")):
        offenders += _scan(path.name, path.read_text())
    assert offenders == []


@pytest.mark.parametrize("snippet", [
    "<script>var a = '{{ x }}';</script>",
    "<SCRIPT type='text/javascript'>var a = '{{ x }}';</SCRIPT >",
    "<script>var a = '{{ x }}';</script\t\n bar>",
    "<script>var a = 1;</script\t\n bar><script>var b = '{{ x }}';</script/>",
    "<script>var a = '{{ x }}';",
    """<button onclick="go('{{ x }}')">""",
    """<button onClick='go("{{ x }}")'>""",
    """<form ONSUBMIT="return confirm('{{ x }}')">""",
    """<a hx-vals='{"a": "{{ x }}"}'>""",
])
def test_scanner_catches_every_spelling(snippet):
    assert _scan("t.html", snippet), snippet


def test_scanner_ignores_data_attributes_and_literal_hx_target():
    assert _scan("t.html", """<b data-confirm="{{ x }}" hx-headers='{"HX-Target": "{{ hx_target }}"}'>""") == []


@pytest.fixture
def authed(client, db):
    g, _ = Group.objects.get_or_create(name="admin")
    u = User.objects.create_user(username="js-admin", password="x")
    u.groups.add(g)
    client.force_login(u)
    return client


def test_workload_history_toggle_carries_scope_in_data_attributes(authed):
    # A name that would break out of a JS string; such a name cannot be
    # auto-registered any more, but rows created before may exist.
    c = Cluster.objects.create(name="c'-alert(1)-'", environment=Environment.PROD.value)
    ns = Namespace.objects.create(cluster=c, name="edge")
    Workload.objects.create(cluster=c, namespace=ns, kind="Deployment", name="api", deployed=True)

    resp = authed.get(reverse("workloads-detail", kwargs={"kind": "Deployment", "name": "api"}),
                      {"cluster": c.name, "namespace": "edge"})

    assert resp.status_code == 200
    body = resp.content.decode()
    assert 'data-history-toggle' in body
    assert 'data-cluster="c&#x27;-alert(1)-&#x27;"' in body
    assert 'data-namespace="edge"' in body
