from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from .rule_catalog import finding
from .safe_file_xml import map_path, read_text
from .secret_masking import shorten

# ═══════════════════════════════════════════════════════════════
# ANALYZER — AppArmor / SELinux
# ═══════════════════════════════════════════════════════════════


_AA_BROAD = [
    (re.compile(r"^\s*/\*\*\s+[a-z]*w", re.M), "recursive write on /**"),
    (re.compile(r"^\s*/\s*\*\*?\s+[a-z]*w", re.M), "write on /"),
    (re.compile(r"capability\s+(sys_admin|sys_module|sys_rawio|sys_ptrace|dac_override)", re.I), "dangerous capability"),
    (re.compile(r"^\s*/\*\*\s+[a-z]*ux", re.M), "unconfined exec /**"),
    (re.compile(r"\bunconfined\b"), "unconfined flag"),
]

def audit_apparmor(files: List[str], root: Optional[str], security_driver: Optional[List[str]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    uses_aa = bool(security_driver) and any("apparmor" in s.lower() for s in (security_driver or []))
    if uses_aa and not files:
        out.append(finding("MAC-001", map_path(root, "/etc/apparmor.d/libvirt"),
                           "security_driver=apparmor; no libvirt profiles found"))
    for f in files:
        t = read_text(f) or ""
        for rx, label in _AA_BROAD:
            m = rx.search(t)
            if m:
                out.append(finding("MAC-002", f, f"{label}: {shorten(m.group(0), 60)}",
                                   line=t.count("\n", 0, m.start()) + 1))
                break
        m = re.search(r"flags\s*=\s*\([^)]*complain", t)
        if m:
            out.append(finding("MAC-004", f, shorten(m.group(0), 60), line=t.count("\n", 0, m.start()) + 1))
    return out

def audit_selinux(path: str, text: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    m = re.search(r"^\s*SELINUX\s*=\s*(\w+)", text, re.M)
    if m and m.group(1).lower() in ("disabled", "permissive"):
        out.append(finding("MAC-003", path, f"SELINUX={m.group(1)}", line=text.count("\n", 0, m.start()) + 1))
    return out
