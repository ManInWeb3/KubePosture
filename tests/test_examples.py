"""The optional admission example parses and its binding names its policy."""
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


def test_require_digest_example():
    docs = list(yaml.safe_load_all((ROOT / "examples/kubernetes/require-digest.yaml").read_text()))
    policy, binding = docs
    assert policy["kind"] == "ValidatingAdmissionPolicy"
    assert binding["kind"] == "ValidatingAdmissionPolicyBinding"
    assert binding["spec"]["policyName"] == policy["metadata"]["name"]
    assert "@sha256:" in policy["spec"]["variables"][0]["expression"]
