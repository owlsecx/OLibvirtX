from __future__ import annotations

import re
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List

from .analyze_domain_xml import _CMDLINE_SECRET_RE, _TEMP_PREFIXES, _attr, secret_hints
from .config import CONFIG
from .rule_catalog import finding
from .safe_file_xml import file_mode, map_path, parse_octal, perm_str

# ═══════════════════════════════════════════════════════════════
# ANALYZER — POOLS / SECRETS / NETWORKS / NWFILTERS
# ═══════════════════════════════════════════════════════════════


def audit_pool(path: str, root_el: ET.Element, ctx: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    name = (root_el.findtext("name") or "?").strip()
    ptype = root_el.get("type", "dir")
    tpath = (root_el.findtext("target/path") or "").strip()
    mode_txt = (root_el.findtext("target/permissions/mode") or "").strip()
    tag = f"[pool {name}] "
    if mode_txt:
        m = parse_octal(mode_txt)
        if m is not None and m & 0o007 and (m & 0o002 or m & 0o004):
            out.append(finding("POOL-001", path, tag + f"<mode>{mode_txt}</mode>",
                               severity="high" if m & 0o002 else None))
    if tpath:
        if tpath.startswith(_TEMP_PREFIXES) or tpath in ("/tmp", "/var/tmp", "/dev/shm"):
            out.append(finding("POOL-003", path, tag + tpath))
        if CONFIG.get("check_perms", True) and ptype in ("dir", "fs", "netfs"):
            m = file_mode(map_path(ctx.get("root"), tpath))
            if m is not None and m & 0o002:
                out.append(finding("POOL-002", path, tag + f"{tpath} mode {perm_str(m)}"))
    if ptype in ("iscsi", "iscsi-direct", "rbd", "netfs", "gluster", "sheepdog"):
        if root_el.find("source/auth") is None:
            host = _attr(root_el.find("source/host"), "name", "?")
            sev = "low" if ptype == "netfs" else None
            out.append(finding("POOL-004", path, tag + f"{ptype} host={host} no <auth>", severity=sev))
        sec = root_el.find("source/auth/secret")
        if sec is not None and sec.get("uuid"):
            ctx.setdefault("secret_refs", []).append((sec.get("uuid"), path, name))
    return out

def audit_secret(path: str, root_el: ET.Element, ctx: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    uuid = (root_el.findtext("uuid") or "").strip()
    usage = root_el.find("usage")
    desc = (root_el.findtext("description") or "").strip()
    utype = _attr(usage, "type", "?")
    tag = f"[secret {uuid[:8] or '?'}… {utype}] "
    ctx.setdefault("secret_uuids", set()).add(uuid)
    if root_el.get("private", "no") != "yes":
        out.append(finding("SEC-001", path, tag + "private='no'"))
    # value file next to the XML: <uuid>.base64 — presence/perms only, never read
    if uuid:
        vf = Path(path).with_name(uuid + ".base64")
        if vf.exists():
            m = file_mode(str(vf))
            if root_el.get("ephemeral", "no") != "yes":
                out.append(finding("SEC-003", str(vf), tag + f"value file present ({vf.stat().st_size} bytes, not read)"))
            if m is not None and m & 0o044:
                out.append(finding("SEC-002", str(vf), tag + f"mode {perm_str(m)}"))
    if desc and _CMDLINE_SECRET_RE.search(desc) and re.search(r"[=:]\s*\S", desc):
        out.append(finding("DOM-020", path, tag + f"description: secret indicator(s) {secret_hints(desc)} — values masked",
                           severity="medium"))
        ctx.setdefault("_secret_values", []).append(desc)
    return out

def audit_network(path: str, root_el: ET.Element, ctx: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    name = (root_el.findtext("name") or "?").strip()
    fw = root_el.find("forward")
    if fw is None:
        return out
    mode = fw.get("mode", "nat")
    if mode == "open":
        out.append(finding("NET-001", path, f"[net {name}] forward mode='open'"))
    elif mode in ("route", "bridge", "passthrough", "hostdev"):
        out.append(finding("NET-002", path, f"[net {name}] forward mode='{mode}'"))
    return out

def audit_nwfilter(path: str, root_el: ET.Element, ctx: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    name = root_el.get("name", "?")
    ctx.setdefault("nwfilters", set()).add(name)
    for r in root_el.findall("rule"):
        if r.get("action") == "accept" and len(list(r)) == 0 and r.get("direction", "inout") == "inout":
            out.append(finding("NET-003", path, f"[nwfilter {name}] unconditional accept (priority {r.get('priority', '500')})"))
            break
    return out
