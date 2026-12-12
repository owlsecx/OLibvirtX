from __future__ import annotations

from pathlib import Path
from typing import Any, Dict

from .colour_design_system import C, color
from .finding_model import SEVERITIES, sev_at_least, sev_label
from .scoring import filter_findings, grade_color
from .secret_masking import shorten
from .ui_primitives import hint, info, ok, section, table, warn, wrap_print

# ═══════════════════════════════════════════════════════════════
# RENDERING (terminal)
# ═══════════════════════════════════════════════════════════════


def score_bar(score: int, width: int = 24) -> str:
    filled = int(width * max(0, min(score, 100)) / 100)
    clr = C.GREEN if score >= 80 else C.YELLOW if score >= 60 else C.RED
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)

def render_summary(rep: Dict[str, Any]) -> None:
    sc = rep["score"]
    section("Summary")
    info(f"Files scanned : {len(rep['scanned'])}   Domains: {len(rep['domains'])}   "
         f"Elapsed: {rep['elapsed']}s")
    if rep.get("root"):
        info(f"Root          : {rep['root']}")
    cnt = sc["counts"]
    print("  " + "  ".join(sev_label(s) + " " + color(str(cnt.get(s, 0)), C.BOLD) for s in SEVERITIES))
    g = sc["grade"]
    print(f"\n  Score  {score_bar(sc['score'])}  {color(str(sc['score']) + '/100', C.BOLD)}   "
          f"Grade {color(g, grade_color(g) + C.BOLD)}")
    for e in rep.get("errors", [])[:5]:
        warn(e)

def render_findings(rep: Dict[str, Any], minimum: str = "info", verbose: bool = True) -> None:
    fs = filter_findings(rep["findings"], minimum)
    section(f"Findings ({len(fs)} ≥ {minimum})")
    if not fs:
        ok("No findings at or above this severity.")
        return
    cur_area = None
    for f in fs if verbose else []:
        if f["area"] != cur_area:
            cur_area = f["area"]
            print(color(f"\n  ── {cur_area.upper()} ", C.MAGENTA + C.BOLD))
        loc = Path(f["file"]).name + (f":{f['line']}" if f["line"] else "")
        print(f"  {sev_label(f['severity'])} {color(f['rule'], C.CYAN)}  {color(f['title'], C.WHITE)}")
        print(f"      {color('where', C.DIM)} {loc}   {color(f['cwe'] + ' · ' + f['mitre'] + ' · ' + f['cis'], C.DIM)}")
        if f["evidence"]:
            print(f"      {color('evid ', C.DIM)} {color(shorten(f['evidence'], 110), C.YELLOW)}")
        wrap_print("fix: " + f["fix"], indent=6, clr=C.GREEN)
    if not verbose:
        rows = [[sev_label(f["severity"]), f["rule"], shorten(f["title"], 46),
                 Path(f["file"]).name] for f in fs]
        table(["Severity", "Rule", "Title", "File"], rows)

def render_report(rep: Dict[str, Any], minimum: str = "info", verbose: bool = True) -> None:
    render_summary(rep)
    render_findings(rep, minimum, verbose)
    top = [f for f in rep["findings"] if sev_at_least(f["severity"], "high")][:5]
    if top:
        section("Top actions")
        for f in top:
            hint(f"{f['rule']}: {shorten(f['fix'], 90)}")
