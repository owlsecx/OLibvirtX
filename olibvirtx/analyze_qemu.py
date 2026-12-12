from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from .config import CONFIG
from .libvirt_conf_parser import ConfFile
from .rule_catalog import finding
from .safe_file_xml import is_loopback, truthy
from .secret_masking import mask

# ═══════════════════════════════════════════════════════════════
# ANALYZER — qemu.conf
# ═══════════════════════════════════════════════════════════════


_SENSITIVE_DEVS = ("/dev/mem", "/dev/kmem", "/dev/port", "/dev/sd", "/dev/nvme", "/dev/vd",
                   "/dev/hd", "/dev/input", "/dev/dm-", "/dev/mapper", "/dev/tty", "/dev/bus/usb",
                   "/dev/disk", "/dev/loop", "/dev/fuse")

def audit_qemu_conf(path: str, text: str, root: Optional[str] = None) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    cf_ = ConfFile(path, text)
    facts: Dict[str, Any] = {}
    for e in cf_.errors[:3]:
        out.append(finding("FS-002", path, evidence=e))
    user = cf_.get_str("user", "").strip().lower()
    group = cf_.get_str("group", "").strip().lower()
    if user in ("root", "+0", "0"):
        out.append(finding("QEM-001", path, f'user = "{user}"', line=cf_.line("user")))
    if group in ("root", "+0", "0"):
        out.append(finding("QEM-002", path, f'group = "{group}"', line=cf_.line("group")))
    if cf_.has("clear_emulator_capabilities") and not truthy(cf_.get("clear_emulator_capabilities")):
        out.append(finding("QEM-003", path, "clear_emulator_capabilities = 0",
                           line=cf_.line("clear_emulator_capabilities")))
    sd = cf_.get_list("security_driver")
    facts["security_driver"] = sd
    if sd is not None and (not sd or all(s.lower() == "none" for s in sd)):
        out.append(finding("QEM-004", path, f"security_driver = {sd}", line=cf_.line("security_driver")))
    if cf_.has("security_default_confined") and not truthy(cf_.get("security_default_confined")):
        out.append(finding("QEM-016", path, "security_default_confined = 0",
                           line=cf_.line("security_default_confined")))
        facts["default_unconfined"] = True
    if cf_.has("security_require_confined") and not truthy(cf_.get("security_require_confined")):
        out.append(finding("QEM-017", path, "security_require_confined = 0",
                           line=cf_.line("security_require_confined")))
    ns = cf_.get_list("namespaces")
    if ns is not None and not [x for x in ns if x.strip()]:
        out.append(finding("QEM-005", path, "namespaces = []", line=cf_.line("namespaces")))
    if cf_.has("nbd_tls") and not truthy(cf_.get("nbd_tls")):
        out.append(finding("QEM-006", path, "nbd_tls = 0", line=cf_.line("nbd_tls")))
    if cf_.has("seccomp_sandbox") and cf_.get_int("seccomp_sandbox") == 0:
        out.append(finding("QEM-019", path, "seccomp_sandbox = 0", line=cf_.line("seccomp_sandbox")))
    if cf_.has("default_tls_x509_verify") and not truthy(cf_.get("default_tls_x509_verify")):
        out.append(finding("QEM-020", path, "default_tls_x509_verify = 0",
                           line=cf_.line("default_tls_x509_verify")))
    if truthy(cf_.get("relaxed_acs_check", 0)):
        out.append(finding("QEM-021", path, "relaxed_acs_check = 1", line=cf_.line("relaxed_acs_check")))
    if cf_.has("chardev_tls") and not truthy(cf_.get("chardev_tls")):
        out.append(finding("QEM-022", path, "chardev_tls = 0", line=cf_.line("chardev_tls"),
                           severity="low"))
    acl = cf_.get_list("cgroup_device_acl") or []
    bad_dev = [d for d in acl if any(d.startswith(s) for s in _SENSITIVE_DEVS)]
    if bad_dev:
        out.append(finding("QEM-018", path, "cgroup_device_acl += " + ", ".join(bad_dev[:5]),
                           line=cf_.line("cgroup_device_acl")))
    # ── consoles ──
    pw_present = False
    vl = cf_.get_str("vnc_listen", "127.0.0.1")
    if cf_.has("vnc_listen") and not is_loopback(vl):
        out.append(finding("QEM-007", path, f'vnc_listen = "{vl}"', line=cf_.line("vnc_listen")))
        pw = cf_.get_str("vnc_password", "")
        sasl = truthy(cf_.get("vnc_sasl", 0))
        tls_v = truthy(cf_.get("vnc_tls", 0)) and truthy(cf_.get("vnc_tls_x509_verify", 0))
        if not pw and not sasl and not tls_v:
            out.append(finding("QEM-008", path, "vnc_password = " + mask(pw),
                               line=cf_.line("vnc_password") or cf_.line("vnc_listen")))
        if not truthy(cf_.get("vnc_tls", 0)):
            out.append(finding("QEM-010", path, "vnc_tls = 0", line=cf_.line("vnc_tls")))
    vpw = cf_.get_str("vnc_password", "")
    if vpw:
        pw_present = True
        if len(vpw) < int(CONFIG.get("min_vnc_password", 8)) or vpw.lower() in ("password", "changeme", "secret", "admin", "qwerty", "12345678"):
            out.append(finding("QEM-009", path, "vnc_password = " + mask(vpw), line=cf_.line("vnc_password")))
    sl = cf_.get_str("spice_listen", "127.0.0.1")
    if cf_.has("spice_listen") and not is_loopback(sl):
        out.append(finding("QEM-011", path, f'spice_listen = "{sl}"', line=cf_.line("spice_listen")))
        if not truthy(cf_.get("spice_tls", 0)):
            out.append(finding("QEM-012", path, "spice_tls = 0", line=cf_.line("spice_tls")))
        spw = cf_.get_str("spice_password", "")
        if not spw and not truthy(cf_.get("spice_sasl", 0)):
            out.append(finding("QEM-013", path, "spice_password = " + mask(spw),
                               line=cf_.line("spice_password") or cf_.line("spice_listen")))
    if cf_.get_str("spice_password", ""):
        pw_present = True
    if pw_present:
        out.append(finding("QEM-023", path, "console password present (masked)"))
        facts["has_password"] = True
    for k, rid in (("save_image_format", "QEM-014"), ("dump_image_format", "QEM-015")):
        v = cf_.get_str(k, "").lower()
        if v == "raw":
            out.append(finding(rid, path, f'{k} = "raw"', line=cf_.line(k)))
    return out, facts
