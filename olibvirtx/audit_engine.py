from __future__ import annotations

import re
import sys
import time
import uuid
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Tuple

from .identity_constants import __version__
from .analyze_apparmor_selinux import audit_apparmor, audit_selinux
from .analyze_domain_xml import audit_domain
from .analyze_libvirtd import audit_libvirtd
from .analyze_pools_secrets import audit_network, audit_nwfilter, audit_pool, audit_secret
from .analyze_qemu import audit_qemu_conf
from .config import CONFIG
from .discovery import classify_xml, discover
from .finding_model import _SEV_RANK
from .libvirt_conf_parser import ConfFile
from .rule_catalog import finding
from .safe_file_xml import UnsafeXML, _DTD_RE, _ctx_line, file_mode, is_loopback, map_path, perm_str, read_text, safe_xml, strip_ns, truthy
from .scoring import compute_score
from .secret_masking import mask, shorten
from .ui_primitives import progress_bar, stamp

# ═══════════════════════════════════════════════════════════════
# AUDIT ORCHESTRATION
# ═══════════════════════════════════════════════════════════════


def _fs_check(path: str, has_secret: bool) -> List[Dict[str, Any]]:
    if not CONFIG.get("check_perms", True):
        return []
    m = file_mode(path)
    if m is None:
        return []
    if m & 0o002:
        return [finding("FS-001", path, f"mode {perm_str(m)} (world-writable)", severity="high")]
    if has_secret and m & 0o004:
        return [finding("FS-001", path, f"mode {perm_str(m)} (world-readable, contains secrets)")]
    return []

def _harvest_secret_values(text: str, store: List[str]) -> None:
    for m in re.finditer(r"^\s*(\w*password\w*)\s*=\s*\"([^\"]*)\"", text, re.M):
        if m.group(2):
            store.append(m.group(2))

def _scrub(findings: List[Dict[str, Any]], secrets: List[str]) -> None:
    """Belt-and-braces: remove any harvested secret value from evidence/detail."""
    vals = set()
    for s in secrets:
        s = str(s)
        if len(s) >= 3:
            vals.add(s)
        for part in re.split(r"[\s,;&]+", s):
            if "=" in part:
                v = part.split("=", 1)[1].strip("\"'")
                if len(v) >= 4:
                    vals.add(v)
            elif ":" in part and "@" in part:
                vals.add(part)
    ordered = sorted(vals, key=len, reverse=True)
    for f in findings:
        for k in ("evidence", "detail"):
            t = f.get(k, "")
            for v in ordered:
                if v and v in t:
                    t = t.replace(v, mask(v))
            f[k] = t

def run_audit(libvirtd: Optional[List[str]] = None, qemu_conf: Optional[List[str]] = None,
              xml_files: Optional[List[str]] = None, root: Optional[str] = None,
              progress: bool = False) -> Dict[str, Any]:
    t0 = time.time()
    libvirtd = list(libvirtd or [])
    qemu_conf = list(qemu_conf or [])
    xml_files = list(xml_files or [])
    aa_files: List[str] = []
    se_files: List[str] = []
    if root:
        d = discover(root)
        libvirtd += [p for p in d["libvirtd"] if p not in libvirtd]
        qemu_conf += [p for p in d["qemu"] if p not in qemu_conf]
        xml_files += [p for p in d["xml"] if p not in xml_files]
        aa_files, se_files = d["apparmor"], d["selinux"]
    ctx: Dict[str, Any] = {"root": root, "_secret_values": []}
    findings: List[Dict[str, Any]] = []
    scanned: List[Dict[str, str]] = []
    errors: List[str] = []
    total = len(libvirtd) + len(qemu_conf) + len(xml_files) + 1
    step = 0
    def tick(label: str) -> None:
        nonlocal step
        step += 1
        if progress and sys.stdout.isatty():
            sys.stdout.write("\r" + progress_bar(step, total, label=shorten(label, 30)) + " " * 4)
            sys.stdout.flush()
    for p in qemu_conf:
        tick(p)
        t = read_text(p)
        if t is None:
            errors.append(f"unreadable: {p}"); continue
        _harvest_secret_values(t, ctx["_secret_values"])
        fs, facts = audit_qemu_conf(p, t, root)
        findings += fs
        findings += _fs_check(p, bool(facts.get("has_password")))
        ctx["security_driver"] = facts.get("security_driver")
        ctx["default_unconfined"] = facts.get("default_unconfined", False)
        cfq = ConfFile(p, t)
        ctx["relaxed_acs"] = truthy(cfq.get("relaxed_acs_check", 0))
        ctx["qemu_public_listen"] = {
            "vnc": cfq.has("vnc_listen") and not is_loopback(cfq.get_str("vnc_listen")),
            "spice": cfq.has("spice_listen") and not is_loopback(cfq.get_str("spice_listen")),
        }
        scanned.append({"file": p, "kind": "qemu.conf"})
    for p in libvirtd:
        tick(p)
        t = read_text(p)
        if t is None:
            errors.append(f"unreadable: {p}"); continue
        findings += audit_libvirtd(p, t)
        findings += _fs_check(p, False)
        scanned.append({"file": p, "kind": "libvirtd.conf"})
    pending_domains: List[Tuple[str, str]] = []
    for p in xml_files:
        tick(p)
        t = read_text(p)
        if t is None:
            errors.append(f"unreadable: {p}"); continue
        kind = classify_xml(t)
        if _DTD_RE.search(t):
            findings.append(finding("DOM-001", p, "DOCTYPE/ENTITY declaration refused", line=_ctx_line(t, "<!")))
            scanned.append({"file": p, "kind": "refused"})
            continue
        if kind == "domain":
            pending_domains.append((p, t)); continue
        try:
            el = safe_xml(t)
        except (UnsafeXML, ET.ParseError) as e:
            findings.append(finding("FS-002", p, f"XML error: {e}"))
            scanned.append({"file": p, "kind": "invalid"})
            continue
        tagn = strip_ns(el.tag)
        if tagn == "pool":
            findings += audit_pool(p, el, ctx)
        elif tagn == "secret":
            findings += audit_secret(p, el, ctx)
            findings += _fs_check(p, False)
        elif tagn == "network":
            findings += audit_network(p, el, ctx)
        elif tagn == "filter":
            findings += audit_nwfilter(p, el, ctx)
        scanned.append({"file": p, "kind": tagn})
    for p, t in pending_domains:
        findings += audit_domain(p, t, ctx)
        findings += _fs_check(p, bool(re.search(r"passwd=|<cmdline>[^<]*pass", t)))
        scanned.append({"file": p, "kind": "domain"})
    tick("cross-checks")
    if root or aa_files:
        findings += audit_apparmor(aa_files, root, ctx.get("security_driver"))
    for p in se_files:
        t = read_text(p) or ""
        findings += audit_selinux(p, t)
        scanned.append({"file": p, "kind": "selinux"})
    # nwfilter coverage
    if ctx.get("interfaces") and root and not ctx.get("nwfilters"):
        findings.append(finding("DOM-023", map_path(root, "/etc/libvirt/nwfilter"),
                                f"{ctx['interfaces']} interface(s), 0 nwfilter definitions"))
    # dangling secret refs
    known = ctx.get("secret_uuids", set())
    if root:
        for uuid, p, nm in ctx.get("secret_refs", []):
            if uuid not in known:
                findings.append(finding("SEC-004", p, f"[{nm}] secret {uuid[:8]}… not defined"))
    if progress and sys.stdout.isatty():
        sys.stdout.write("\r" + " " * 70 + "\r")
    _scrub(findings, ctx.get("_secret_values", []))
    findings = _dedupe(findings)
    findings.sort(key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"], f["file"]))
    score = compute_score(findings)
    return {
        "tool": "OLibvirtX", "version": __version__, "generated": stamp(utc=True) + " UTC",
        "root": root or "", "scanned": scanned, "errors": errors,
        "domains": ctx.get("domains", []), "findings": findings,
        "score": score, "elapsed": round(time.time() - t0, 3),
    }

def _dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen = set(); out = []
    for f in findings:
        k = (f["rule"], f["file"], f["evidence"])
        if k in seen:
            continue
        seen.add(k); out.append(f)
    return out
