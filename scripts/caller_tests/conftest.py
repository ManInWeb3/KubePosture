"""A fake urlopen for the CI callers: no network. Answers the GitHub OIDC token request
itself and serves queued answers (a dict → 200 JSON, bytes → 200 raw, an exception → raised)
to every other request, recording each one."""
import io
import json
from urllib.error import HTTPError

import pytest

OIDC_URL = "https://token.actions.example/idtoken?api-version=2.0"
DIGEST = "sha256:" + "a" * 64


class _Resp:
    def __init__(self, raw: bytes):
        self._raw = raw

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self):
        return self._raw


class FakeOpener:
    def __init__(self, *answers):
        self.answers = list(answers)
        self.requests = []
        self.token_requests = []

    def __call__(self, req, timeout=None):
        assert timeout == 60
        if req.full_url.startswith(OIDC_URL.split("?")[0]):
            self.token_requests.append(req)
            return _Resp(json.dumps({"value": "gh.oidc.jwt"}).encode())
        self.requests.append(req)
        answer = self.answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return _Resp(answer if isinstance(answer, bytes) else json.dumps(answer).encode())

    @property
    def body(self) -> dict:
        return json.loads(self.requests[-1].data)

    def header(self, name: str, n: int = -1):
        return self.requests[n].get_header(name.capitalize())


def http_error(code: int, body=None) -> HTTPError:
    raw = json.dumps(body).encode() if isinstance(body, dict) else (body or b"")
    return HTTPError("https://kp.example/x", code, "Error", {}, io.BytesIO(raw))


@pytest.fixture
def env(tmp_path):
    return {"KUBEPOSTURE_URL": "https://kp.example", "KUBEPOSTURE_TOKEN": "static.jwt.token",
            "GITHUB_STEP_SUMMARY": str(tmp_path / "summary.md")}
