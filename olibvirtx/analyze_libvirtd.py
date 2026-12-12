from __future__ import annotations

import grp
import re
from typing import Any, Dict, List, Optional

from .config import CONFIG
from .libvirt_conf_parser import ConfFile
from .rule_catalog import finding
from .safe_file_xml import is_loopback, parse_octal, truthy
from .secret_masking import shorten

# ═══════════════════════════════════════════════════════════════
# ANALYZER — libvirtd.conf
# ═══════════════════════════════════════════════════════════════


_BROAD_GROUPS = {"users", "staff", "wheel", "adm", "sudo", "everyone", "domain users"}

def _sock_perm_issue(v: Any, allow: int) -> Optional[int]:
    m = parse_octal(v)
    if m is None:
        return None
    return m if (m & ~allow) else None

def audit_libvirtd(path: str, text: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    cf_ = ConfFile(path, text)
    for e in cf_.errors[:3]:
        out.append(finding("FS-002", path, evidence=e))
    listen_tcp = truthy(cf_.get("listen_tcp", 0))
    listen_tls = truthy(cf_.get("listen_tls", 0)) if cf_.has("listen_tls") else False
    if listen_tcp:
        out.append(finding("LVD-001", path, "listen_tcp = 1", line=cf_.line("listen_tcp")))
        auth = cf_.get_str("auth_tcp", "sasl").lower()
        if auth == "none":
            out.append(finding("LVD-002", path, 'auth_tcp = "none"', line=cf_.line("auth_tcp")))
        if cf_.has("tcp_port"):
            out.append(finding("LVD-006", path, f"tcp_port = {cf_.get_str('tcp_port')}",
                               line=cf_.line("tcp_port")))
    if listen_tcp or listen_tls:
        la = cf_.get_str("listen_addr", "0.0.0.0")
        if not is_loopback(la) and la.strip() in ("0.0.0.0", "::", "*", ""):
            out.append(finding("LVD-012", path, f"listen_addr = {la or '<default: all>'}",
                               line=cf_.line("listen_addr")))
    if listen_tls:
        if truthy(cf_.get("tls_no_verify_certificate", 0)):
            out.append(finding("LVD-008", path, "tls_no_verify_certificate = 1",
                               line=cf_.line("tls_no_verify_certificate")))
        dn = cf_.get_list("tls_allowed_dn_list")
        auth_tls = cf_.get_str("auth_tls", "none").lower()
        if not dn:
            if auth_tls == "none":
                out.append(finding("LVD-016", path, 'auth_tls = "none", tls_allowed_dn_list unset',
                                   line=cf_.line("auth_tls")))
            else:
                out.append(finding("LVD-011", path, "tls_allowed_dn_list unset"))
    elif truthy(cf_.get("tls_no_verify_certificate", 0)):
        out.append(finding("LVD-008", path, "tls_no_verify_certificate = 1 (inactive: listen_tls=0)",
                           line=cf_.line("tls_no_verify_certificate"), severity="low"))
    if truthy(cf_.get("tls_no_sanity_certificate", 0)):
        out.append(finding("LVD-009", path, "tls_no_sanity_certificate = 1",
                           line=cf_.line("tls_no_sanity_certificate")))
    tp = cf_.get_str("tls_priority", "")
    if tp and re.search(r"VERS-SSL3|VERS-TLS1\.0|VERS-TLS1\.1|\+ARCFOUR|\+3DES|\+RSA-EXPORT|%COMPAT|NONE:", tp, re.I):
        out.append(finding("LVD-018", path, f"tls_priority = {shorten(tp, 60)}",
                           line=cf_.line("tls_priority")))
    if cf_.get_str("auth_unix_rw", "polkit").lower() == "none":
        out.append(finding("LVD-003", path, 'auth_unix_rw = "none"', line=cf_.line("auth_unix_rw")))
    if cf_.has("unix_sock_rw_perms"):
        bad = _sock_perm_issue(cf_.get("unix_sock_rw_perms"), 0o770)
        if bad is not None:
            out.append(finding("LVD-004", path, f"unix_sock_rw_perms = {bad:04o}",
                               line=cf_.line("unix_sock_rw_perms")))
    if cf_.has("unix_sock_admin_perms"):
        bad = _sock_perm_issue(cf_.get("unix_sock_admin_perms"), 0o700)
        if bad is not None:
            out.append(finding("LVD-005", path, f"unix_sock_admin_perms = {bad:04o}",
                               line=cf_.line("unix_sock_admin_perms")))
    grp = cf_.get_str("unix_sock_group", "").lower()
    if grp in _BROAD_GROUPS:
        out.append(finding("LVD-019", path, f'unix_sock_group = "{grp}"',
                           line=cf_.line("unix_sock_group")))
    if truthy(cf_.get("mdns_adv", 0)):
        out.append(finding("LVD-007", path, "mdns_adv = 1", line=cf_.line("mdns_adv")))
    ad = cf_.get_list("access_drivers")
    if not ad or all(a.lower() == "none" for a in ad):
        out.append(finding("LVD-010", path, "access_drivers = " + (str(ad) if ad is not None else "<unset>"),
                           line=cf_.line("access_drivers")))
    al = cf_.get_int("audit_level")
    if al == 0 or (cf_.has("audit_logging") and not truthy(cf_.get("audit_logging"))):
        ev = f"audit_level = {al}" if al == 0 else "audit_logging = 0"
        out.append(finding("LVD-013", path, ev, line=cf_.line("audit_level") or cf_.line("audit_logging")))
    if cf_.get_int("log_level") == 1:
        out.append(finding("LVD-014", path, "log_level = 1", line=cf_.line("log_level")))
    mac = cf_.get_int("max_anonymous_clients")
    if mac is not None and mac > int(CONFIG.get("max_anon_clients", 20)):
        out.append(finding("LVD-015", path, f"max_anonymous_clients = {mac}",
                           line=cf_.line("max_anonymous_clients")))
    for k in ("auth_tcp", "auth_tls", "auth_unix_rw"):
        if cf_.get_str(k, "").lower() == "sasl" and (k != "auth_tcp" or listen_tcp) \
                and (k != "auth_tls" or listen_tls):
            if not cf_.get_list("sasl_allowed_username_list"):
                out.append(finding("LVD-017", path, f'{k} = "sasl", sasl_allowed_username_list unset',
                                   line=cf_.line(k)))
                break
    return out
