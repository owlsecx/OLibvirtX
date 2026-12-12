from __future__ import annotations

import textwrap
from typing import List, Optional

from .rule_catalog import RULES

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE VIEWS
# ═══════════════════════════════════════════════════════════════


def rules_table(area: str = "") -> List[List[str]]:
    rows = []
    for rid, r in RULES.items():
        if area and r["area"] != area:
            continue
        rows.append([rid, r["severity"], r["area"], r["cwe"], r["mitre"], r["title"]])
    return rows

def list_rules_text() -> str:
    lines = [f"{'RULE':<9} {'SEV':<8} {'AREA':<9} {'CWE':<9} {'MITRE':<10} TITLE"]
    for row in rules_table():
        lines.append(f"{row[0]:<9} {row[1]:<8} {row[2]:<9} {row[3]:<9} {row[4]:<10} {row[5]}")
    lines.append(f"\n{len(RULES)} rules")
    return "\n".join(lines)

def explain_rule_text(rid: str) -> Optional[str]:
    r = RULES.get(rid.upper())
    if not r:
        return None
    return "\n".join([
        f"{r['id']} — {r['title']}",
        f"  Severity : {r['severity']}",
        f"  Area     : {r['area']}",
        f"  CWE      : {r['cwe']}   MITRE ATT&CK: {r['mitre']}   {r['cis']}",
        "  Why      : " + textwrap.fill(r["description"], 88, subsequent_indent="             "),
        "  Fix      : " + textwrap.fill(r["fix"], 88, subsequent_indent="             "),
    ])
