"""The suggested class of a unit, from its facts and the recorded answers.

Pure: no database. The first rule that matches wins; RULES lists them in
order with the text shown to the person. The class is a suggestion; the
decision is a person's (`UnitDecision`).

Classes:
  fix_now       exploited in the wild: upgrade or mitigate now
  not_affected  shown not to apply here (by a tool, or by a person with evidence)
  review        an agent says it does not apply: a person must confirm
  upgrade       a fixed version exists: fix, an exception only bridges the rollout
  accept        nothing to upgrade to: accept until a fix appears
"""
from __future__ import annotations

from dataclasses import dataclass, field

# Longest exception per class, in days. Band-dependent where a dict.
LIMIT_DAYS = {
    "fix_now": 7,
    "upgrade": 30,
    "accept": {"immediate": 30, "default": 90},
    "not_affected": {"immediate": 30, "default": 90},
    "review": 0,
}

RULES = [
    ("fix_now_kev", "fix_now", "Listed in CISA KEV"),
    ("fix_now_exploited", "fix_now", "CISA rates exploitation as active"),
    ("not_affected_govulncheck", "not_affected",
     "govulncheck: the vulnerable functions are not in any affected binary"),
    ("not_affected_confirmed", "not_affected",
     "A person answered that the attack condition is not met here, with evidence"),
    ("review_agent_not_met", "review",
     "An agent answered that the attack condition is not met here; a person must confirm"),
    ("accept_no_upstream_fix", "accept", "No release of the image or chart contains the fixed version yet"),
    ("upgrade_fixed_version", "upgrade", "A fixed version exists"),
    ("accept_no_fix", "accept", "No fixed version exists"),
]
_RULE_TEXT = {r[0]: r[2] for r in RULES}


@dataclass(frozen=True)
class Answer:
    value: str
    by_agent: bool
    has_evidence: bool


@dataclass(frozen=True)
class Facts:
    band: str
    kev: bool = False
    exploitation: str = ""          # CISA SSVC: none | poc | active; "" = not rated
    has_fixed_version: bool = False
    is_go: bool = False
    own_images_only: bool = False
    govulncheck: str = "n/a"         # present | absent | not_run | unknown | n/a
    has_advisory_text: bool = False
    condition_met: Answer | None = None
    fix_path: Answer | None = None
    attack_condition: Answer | None = None


@dataclass
class Classification:
    vuln_class: str
    rule: str
    rule_text: str
    max_days: int
    data_gaps: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "class": self.vuln_class, "rule": self.rule, "why": self.rule_text,
            "longest_exception_days": self.max_days, "data_gaps": self.data_gaps,
        }


def max_days(vuln_class: str, band: str) -> int:
    limit = LIMIT_DAYS[vuln_class]
    if isinstance(limit, dict):
        return limit.get(band, limit["default"])
    return limit


def _rule(f: Facts) -> str:
    if f.kev:
        return "fix_now_kev"
    if f.exploitation == "active":
        return "fix_now_exploited"
    if f.govulncheck == "absent":
        return "not_affected_govulncheck"
    cm = f.condition_met
    if cm and cm.value == "no" and not cm.by_agent and cm.has_evidence:
        return "not_affected_confirmed"
    if cm and cm.value == "no" and cm.by_agent:
        return "review_agent_not_met"
    if f.has_fixed_version and f.fix_path and f.fix_path.value == "none":
        return "accept_no_upstream_fix"
    if f.has_fixed_version:
        return "upgrade_fixed_version"
    return "accept_no_fix"


def _gaps(f: Facts, vuln_class: str) -> list[str]:
    gaps = []
    if not f.has_advisory_text:
        gaps.append("advisory text: not fetched (run cve_fetch)")
    if not f.exploitation and not f.kev:
        gaps.append("exploitation: CISA has not rated it")
    if f.is_go and f.govulncheck == "not_run":
        gaps.append("govulncheck: not run on every affected image")
    if vuln_class in ("accept", "upgrade", "review") and f.attack_condition is None:
        gaps.append("attack_condition: not answered")
    if vuln_class in ("accept", "upgrade") and (f.condition_met is None or f.condition_met.value == "unknown"):
        gaps.append("condition_met_here: not answered")
    if vuln_class == "upgrade" and not f.own_images_only and f.fix_path is None:
        gaps.append("fix_path: which upstream release of the image or chart contains the fix")
    return gaps


def classify(f: Facts) -> Classification:
    rule = _rule(f)
    vuln_class = next(c for r, c, _ in RULES if r == rule)
    return Classification(
        vuln_class=vuln_class, rule=rule, rule_text=_RULE_TEXT[rule],
        max_days=max_days(vuln_class, f.band), data_gaps=_gaps(f, vuln_class),
    )
