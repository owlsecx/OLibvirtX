from __future__ import annotations

from typing import Any, Dict, List

from .colour_design_system import C
from .finding_model import SEVERITIES, _SEV_PENALTY, sev_at_least

# ═══════════════════════════════════════════════════════════════
# SCORING
# ═══════════════════════════════════════════════════════════════


def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    # diminishing penalty per rule: first hit full, repeats count 1/3
    per_rule: Dict[str, int] = {}
    penalty = 0.0
    for f in findings:
        n = per_rule.get(f["rule"], 0)
        p = _SEV_PENALTY.get(f["severity"], 0)
        penalty += p if n == 0 else p / 3.0
        per_rule[f["rule"]] = n + 1
    score = max(0, int(round(100 - penalty)))
    if counts["critical"]:
        score = min(score, 49)
    elif counts["high"]:
        score = min(score, 74)
    return {"score": score, "grade": grade_of(score), "counts": counts}

def grade_of(score: int) -> str:
    for thr, g in ((95, "A+"), (90, "A"), (80, "B"), (70, "C"), (60, "D"), (50, "E")):
        if score >= thr:
            return g
    return "F"

def grade_color(g: str) -> str:
    return {"A+": C.GREEN, "A": C.GREEN, "B": C.CYAN, "C": C.YELLOW, "D": C.ORANGE,
            "E": C.ORANGE}.get(g, C.RED)

def filter_findings(findings: List[Dict[str, Any]], minimum: str) -> List[Dict[str, Any]]:
    return [f for f in findings if sev_at_least(f["severity"], minimum)]

def gate(findings: List[Dict[str, Any]], fail_on: str) -> bool:
    if not fail_on or fail_on == "none":
        return False
    return any(sev_at_least(f["severity"], fail_on) for f in findings)
