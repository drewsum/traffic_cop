"""Scoring: each rule's points, times its weight, add up per IP (or hostname); the total
sets the verdict, as in nas_scanner: suspicious at TCOP_SUSPICIOUS_SCORE (40), malicious at
TCOP_MALICIOUS_SCORE (100)."""

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field

from tcop.detect.lan import LAN_RULES
from tcop.detect.rules import RULES, Hit

ALL_RULES = {**RULES, **LAN_RULES}

SUSPICIOUS = "suspicious"
MALICIOUS = "malicious"


@dataclass
class Thresholds:
    suspicious: int = 40
    malicious: int = 100

    def verdict(self, score: float) -> str | None:
        if score >= self.malicious:
            return MALICIOUS
        if score >= self.suspicious:
            return SUSPICIOUS
        return None


def parse_weights(value: str) -> dict[str, float]:
    """TCOP_RULE_WEIGHTS: ``rule=weight`` pairs, comma separated (``geo=0.5,cf_blocked=0``).
    Unlisted rules weigh 1; 0 turns a rule off. Raises ValueError naming what's wrong."""
    weights = dict.fromkeys(ALL_RULES, 1.0)
    for pair in (p.strip() for p in value.split(",")):
        if not pair:
            continue
        name, sep, raw = (s.strip() for s in pair.partition("="))
        if name not in ALL_RULES:
            raise ValueError(
                f"unknown rule {name!r} in TCOP_RULE_WEIGHTS (rules: {', '.join(ALL_RULES)})"
            )
        try:
            weight = float(raw)
        except ValueError:
            weight = -1.0
        if not sep or not weight >= 0:
            raise ValueError(f"bad TCOP_RULE_WEIGHTS entry {pair!r}: use rule=number, e.g. geo=0.5")
        weights[name] = weight
    return weights


@dataclass
class Score:
    kind: str
    subject: str
    score: int
    hits: list[Hit] = field(default_factory=list)

    def evidence(self, weights: dict[str, float]) -> list[dict]:
        return [
            {
                "rule": h.rule,
                "points": round(h.points * weights[h.rule]),
                "summary": h.summary,
                "details": h.details,
            }
            for h in sorted(self.hits, key=lambda h: -h.points * weights[h.rule])
        ]


def run_rules(ctx, weights: dict[str, float], rules: dict | None = None) -> Iterable[Hit]:
    """Every rule's hits on ``ctx``: the internet rules, or ``rules`` (the LAN ones)."""
    for name, rule in (RULES if rules is None else rules).items():
        if weights.get(name, 1.0) > 0:
            yield from rule(ctx)


def score(
    ctx, weights: dict[str, float], rules: dict | None = None
) -> dict[tuple[str, str], Score]:
    """Every subject any rule gave points to, with its weighted total."""
    totals: dict[tuple[str, str], Score] = {}
    points: dict[tuple[str, str], float] = defaultdict(float)
    for hit in run_rules(ctx, weights, rules):
        key = (hit.kind, hit.subject)
        totals.setdefault(key, Score(hit.kind, hit.subject, 0)).hits.append(hit)
        points[key] += hit.points * weights[hit.rule]
    for key, s in totals.items():
        s.score = round(points[key])
    return totals
