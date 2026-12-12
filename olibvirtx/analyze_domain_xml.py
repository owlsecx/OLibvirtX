from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .config import CONFIG
from .rule_catalog import finding
from .safe_file_xml import QEMU_NS, UnsafeXML, _ctx_line, file_mode, is_loopback, map_path, perm_str, safe_xml, strip_ns
from .secret_masking import _SECRET_KEYS_RE, mask, mask_inline, shorten

# ═══════════════════════════════════════════════════════════════
# ANALYZER — DOMAIN XML
# ═══════════════════════════════════════════════════════════════


_DANGEROUS_QEMU_ARGS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"^-monitor$|^-qmp$"), "monitor/QMP exposed"),
    (re.compile(r"^-gdb$|^-s$"), "gdb stub"),
    (re.compile(r"^-sandbox$"), "sandbox override"),
    (re.compile(r"^-runas$"), "runas"),
    (re.compile(r"^-chroot$"), "chroot override"),
    (re.compile(r"^-net$|^-netdev$"), "raw netdev"),
    (re.compile(r"^-device$"), "raw device"),
    (re.compile(r"^-chardev$"), "raw chardev"),
    (re.compile(r"^-object$"), "raw object"),
    (re.compile(r"^-drive$"), "raw drive"),
    (re.compile(r"^-fsdev$|^-virtfs$"), "host filesystem"),
    (re.compile(r"^-incoming$"), "incoming migration"),
    (re.compile(r"^-plugin$"), "TCG plugin"),
]

_DANGEROUS_VALUE_RE = re.compile(
    r"(tcp:|telnet|server=on|server,|,server\b|hostfwd|guestfwd|vfio-pci|pci-assign|"
    r"share=on|mem-path=/dev/(?:mem|shm)|0\.0\.0\.0|sandbox\s*=?\s*off|^off$|"
    r"script=|downscript=|/dev/mem|/dev/sd|file=/|security_model=none|"
    r"ivshmem|elevateprivileges=allow|spawn=allow|unix:/tmp)", re.I)

_CMDLINE_SECRET_RE = re.compile(
    r"(?:passw(?:or)?d|passwd|pwd|secret|token|api[_-]?key|chpasswd|"
    r"ds=nocloud(?:-net)?;[^ ]*s=https?://[^ ]*:[^ ]*@|user-data|hashed_passwd|"
    r"ssh_authorized_keys|root_password|rootpw)", re.I)

def secret_hints(text: str) -> str:
    """Return only the *names* of secret indicators found, never values."""
    hits: List[str] = []
    for m in _CMDLINE_SECRET_RE.finditer(text or ""):
        k = m.group(0).split(";")[0].split("=")[0].lower()[:20]
        if k not in hits:
            hits.append(k)
    return "[" + ", ".join(hits[:6]) + "]"

_SENSITIVE_SHARES = ("/", "/etc", "/root", "/home", "/var", "/boot", "/usr", "/proc", "/sys", "/dev",
                     "/var/lib/libvirt", "/run")

_TEMP_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/")

def _attr(el: Optional[ET.Element], name: str, default: str = "") -> str:
    if el is None:
        return default
    return el.get(name, default) or default

def _graphics_listen(g: ET.Element) -> str:
    addr = g.get("listen")
    for l in g.findall("listen"):
        t = l.get("type", "address")
        if t == "address":
            addr = l.get("address", addr or "")
        elif t in ("socket", "none"):
            return "socket"
        elif t == "network":
            addr = l.get("address", addr or "network")
    return addr if addr is not None else ""

def audit_domain(path: str, text: str, ctx: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    try:
        root = safe_xml(text)
    except UnsafeXML as e:
        return [finding("DOM-001", path, str(e), line=_ctx_line(text, "<!"))]
    except ET.ParseError as e:
        return [finding("FS-002", path, f"XML parse error: {e}")]
    if strip_ns(root.tag) != "domain":
        return [finding("FS-002", path, f"root element <{strip_ns(root.tag)}> is not <domain>")]
    name = (root.findtext("name") or Path(path).stem).strip()
    ctx.setdefault("domains", []).append(name)
    tag = f"[{name}] "
    L = lambda needle: _ctx_line(text, needle)  # noqa: E731

    # ── sVirt ──
    labels = root.findall("seclabel")
    if not labels:
        sev = "medium" if ctx.get("default_unconfined") else None
        out.append(finding("DOM-003", path, tag + "no <seclabel>", severity=sev))
    for sl in labels:
        t = sl.get("type", "dynamic")
        if t == "none":
            out.append(finding("DOM-002", path, tag + "seclabel type='none'", line=L("seclabel")))
        if sl.get("relabel", "yes") == "no" and t != "none":
            out.append(finding("DOM-031", path, tag + "relabel='no'", line=L("relabel")))
        if t == "static":
            lab = (sl.findtext("label") or "").strip()
            if re.search(r"unconfined|:s0$|spc_t|virt_t:s0$", lab) or (":c" not in lab and "selinux" in sl.get("model", "selinux")):
                out.append(finding("DOM-032", path, tag + f"static label {lab or '?'}", line=L("<label")))

    # ── features ──
    feats = root.find("features")
    if feats is not None:
        kvm = feats.find("kvm")
        if kvm is not None and _attr(kvm.find("hidden"), "state") == "on":
            out.append(finding("DOM-025", path, tag + "<kvm><hidden state='on'/>", line=L("hidden")))

    # ── crash ──
    oc = (root.findtext("on_crash") or "").strip()
    if oc.startswith("coredump"):
        out.append(finding("DOM-028", path, tag + f"on_crash={oc}", line=L("on_crash")))

    # ── OS / cmdline / sysinfo secrets ──
    os_el = root.find("os")
    secret_spots: List[Tuple[str, str]] = []
    if os_el is not None:
        cl = os_el.findtext("cmdline") or ""
        if cl and _CMDLINE_SECRET_RE.search(cl):
            secret_spots.append(("os/cmdline", cl))
    for si in root.iter("sysinfo"):
        for el in si.iter():
            val = (el.text or "").strip()
            if val and _CMDLINE_SECRET_RE.search(val):
                secret_spots.append((f"sysinfo/{strip_ns(el.tag)}", val))
    for md in root.iter("metadata"):
        for el in md.iter():
            val = (el.text or "").strip()
            if val and _CMDLINE_SECRET_RE.search(val):
                secret_spots.append((f"metadata/{strip_ns(el.tag)}", val))
    qcl = root.find(f"{{{QEMU_NS}}}commandline")
    qargs: List[str] = []
    if qcl is not None:
        qargs = [a.get("value", "") for a in qcl.findall(f"{{{QEMU_NS}}}arg")]
        for env in qcl.findall(f"{{{QEMU_NS}}}env"):
            nm, vv = env.get("name", ""), env.get("value", "")
            if _SECRET_KEYS_RE.search(nm) and vv:
                secret_spots.append((f"qemu:env {nm}", f"{nm}={vv}"))
        for a in qargs:
            if _CMDLINE_SECRET_RE.search(a):
                secret_spots.append(("qemu:arg", a))
    for where, val in secret_spots:
        out.append(finding("DOM-020", path, tag + f"{where}: secret indicator(s) {secret_hints(val)} — values masked",
                           line=0))
        ctx.setdefault("_secret_values", []).append(val)

    # ── qemu:commandline ──
    if qcl is not None and (qargs or qcl.findall(f"{{{QEMU_NS}}}env")):
        out.append(finding("DOM-021", path, tag + f"{len(qargs)} raw arg(s)", line=L("qemu:commandline")))
        i = 0
        reported = 0
        while i < len(qargs):
            a = qargs[i]
            nxt = qargs[i + 1] if i + 1 < len(qargs) else ""
            for rx, label in _DANGEROUS_QEMU_ARGS:
                if rx.search(a):
                    always = label in ("monitor/QMP exposed", "gdb stub", "runas", "chroot override", "TCG plugin", "incoming migration")
                    if always or _DANGEROUS_VALUE_RE.search(nxt) or (label == "sandbox override" and "off" in nxt):
                        out.append(finding("DOM-022", path,
                                           tag + f"{label}: {a} {shorten(mask_inline(nxt), 70)}",
                                           line=L(a)))
                        reported += 1
                    break
            i += 1
            if reported >= 8:
                break

    devices = root.find("devices")
    if devices is None:
        return out

    # ── emulator ──
    emu = (devices.findtext("emulator") or "").strip()
    if emu and not emu.startswith(("/usr/bin/", "/usr/libexec/", "/usr/lib/", "/usr/local/bin/", "/usr/sbin/")):
        out.append(finding("DOM-027", path, tag + f"emulator {emu}", line=L("<emulator")))

    # ── vIOMMU presence ──
    has_iommu = devices.find("iommu") is not None

    # ── hostdev ──
    for hd in devices.findall("hostdev"):
        typ = hd.get("type", "")
        if hd.get("mode", "subsystem") == "subsystem" and typ == "pci":
            a = hd.find("source/address")
            bdf = "?"
            if a is not None:
                bdf = "{}:{}:{}.{}".format(a.get("domain", "0x0000")[2:], a.get("bus", "0x00")[2:],
                                           a.get("slot", "0x00")[2:], a.get("function", "0x0")[2:])
            if not has_iommu or ctx.get("relaxed_acs"):
                out.append(finding("DOM-004", path, tag + f"PCI {bdf} (no <iommu> device)", line=L("hostdev")))
        elif typ == "usb":
            v = _attr(hd.find("source/vendor"), "id", "?")
            p = _attr(hd.find("source/product"), "id", "?")
            out.append(finding("DOM-005", path, tag + f"USB {v}:{p}", line=L("hostdev")))
        elif typ in ("scsi", "scsi_host", "mdev"):
            out.append(finding("DOM-005", path, tag + f"{typ} host device passthrough", line=L("hostdev"),
                               severity="low"))
    # ── USB redirection ──
    rds = devices.findall("redirdev")
    if rds and devices.find("redirfilter") is None:
        out.append(finding("DOM-006", path, tag + f"{len(rds)} redirdev, no redirfilter", line=L("redirdev")))

    # ── disks ──
    for d in devices.findall("disk"):
        dtype = d.get("type", "file")
        dev = d.get("device", "disk")
        tgt = _attr(d.find("target"), "dev", "?")
        src = d.find("source")
        drv = d.find("driver")
        cache = _attr(drv, "cache", "default")
        shareable = d.find("shareable") is not None
        spath = ""
        if src is not None:
            spath = src.get("file") or src.get("dev") or src.get("dir") or src.get("name") or ""
        if dtype == "block" and shareable:
            out.append(finding("DOM-007", path, tag + f"{tgt} block {spath} shareable", line=L(spath or "shareable")))
        if shareable and cache in ("writeback", "unsafe", "default"):
            out.append(finding("DOM-008", path, tag + f"{tgt} shareable cache={cache}", line=L("shareable"),
                               severity="high" if cache != "default" else "medium"))
        if dtype in ("file", "block") and spath and dev == "disk":
            if spath.startswith(_TEMP_PREFIXES):
                out.append(finding("DOM-010", path, tag + f"{tgt} {spath}", line=L(spath)))
            if CONFIG.get("check_perms", True):
                real = map_path(ctx.get("root"), spath)
                m = file_mode(real)
                if m is not None and (m & 0o006):
                    out.append(finding("DOM-009", path, tag + f"{spath} mode {perm_str(m)}", line=L(spath),
                                       severity="high" if m & 0o002 else "medium"))
            if d.find("encryption") is None and (src is None or src.find("encryption") is None) and d.find("readonly") is None:
                out.append(finding("DOM-030", path, tag + f"{tgt} {spath}"))
        for enc in list(d.iter("encryption")):
            sec = enc.find("secret")
            if sec is not None and sec.get("uuid"):
                ctx.setdefault("secret_refs", []).append((sec.get("uuid"), path, name))
        if dtype == "network" and src is not None:
            proto = src.get("protocol", "")
            if proto in ("nbd", "iscsi", "rbd", "http", "ftp", "gluster", "sheepdog", "tftp"):
                has_auth = d.find("auth") is not None or src.find("auth") is not None
                tls = src.get("tls", "no") == "yes" or proto in ("https", "ftps")
                if not has_auth and not tls:
                    host = _attr(src.find("host"), "name", "?")
                    out.append(finding("DOM-026", path, tag + f"{tgt} {proto}://{host}/{spath}", line=L(proto)))
            for a in d.iter("auth"):
                sec = a.find("secret")
                if sec is not None and sec.get("uuid"):
                    ctx.setdefault("secret_refs", []).append((sec.get("uuid"), path, name))

    # ── filesystem passthrough ──
    for fs in devices.findall("filesystem"):
        src = _attr(fs.find("source"), "dir", "")
        am = fs.get("accessmode", "passthrough")
        ro = fs.find("readonly") is not None
        norm = src.rstrip("/") or "/"
        if norm in _SENSITIVE_SHARES:
            out.append(finding("DOM-024", path, tag + f"{src} accessmode={am}{' ro' if ro else ''}",
                               line=L(src), severity="medium" if ro or am == "squash" else None))

    # ── channels ──
    for ch in devices.findall("channel"):
        if ch.get("type") == "spicevmc":
            out.append(finding("DOM-011", path, tag + "channel spicevmc (vdagent)", line=L("spicevmc")))

    # ── graphics ──
    for g in devices.findall("graphics"):
        gt = g.get("type", "")
        if gt not in ("vnc", "spice", "rdp"):
            continue
        addr = _graphics_listen(g)
        pw = g.get("passwd")
        if pw:
            out.append(finding("DOM-014", path, tag + f"{gt} passwd={mask(pw)}", line=0))
            ctx.setdefault("_secret_values", []).append(pw)
        if addr != "socket" and addr and not is_loopback(addr) and addr.strip("[]") in ("0.0.0.0", "::", "*"):
            if not pw:
                out.append(finding("DOM-012", path, tag + f"{gt} listen={addr} no passwd", line=L("graphics")))
            else:
                out.append(finding("DOM-013", path, tag + f"{gt} listen={addr}", line=L("graphics")))
        elif not addr and gt in ("vnc", "spice") and ctx.get("qemu_public_listen", {}).get(gt):
            out.append(finding("DOM-013", path, tag + f"{gt} inherits public {gt}_listen", line=L("graphics")))

    # ── serial / console / parallel chardevs ──
    for tagname in ("serial", "console", "parallel", "channel"):
        for ch in devices.findall(tagname):
            ct = ch.get("type", "")
            if ct not in ("tcp", "udp", "telnet"):
                continue
            for s in ch.findall("source"):
                if s.get("mode", "connect") == "bind" or ct == "udp":
                    host = s.get("host", "0.0.0.0")
                    if not is_loopback(host):
                        proto = _attr(ch.find("protocol"), "type", "raw")
                        tls = s.get("tls", "no") == "yes"
                        out.append(finding("DOM-015", path, tag + f"{tagname} {ct} bind {host}:{s.get('service','?')} ({proto})",
                                           line=L(s.get("service", "bind")), severity="medium" if tls else None))
                        if not tls and ctx.get("chardev_tls_off"):
                            pass

    # ── interfaces ──
    for nic in devices.findall("interface"):
        it = nic.get("type", "")
        mac = _attr(nic.find("mac"), "address", "?")
        if it == "direct":
            mode = _attr(nic.find("source"), "mode", "vepa")
            out.append(finding("DOM-016", path, tag + f"macvtap dev={_attr(nic.find('source'), 'dev', '?')} mode={mode}",
                               line=L("direct"), severity="high" if mode == "passthrough" else None))
        if it == "ethernet" and nic.find("script") is not None:
            out.append(finding("DOM-029", path, tag + f"script={_attr(nic.find('script'), 'path', '?')}", line=L("<script")))
        if it in ("bridge", "network", "ethernet") and nic.find("filterref") is None:
            out.append(finding("DOM-017", path, tag + f"{it} {mac} no filterref", line=L(mac)))
        fr = nic.find("filterref")
        if fr is not None:
            ctx.setdefault("filter_refs", []).append(fr.get("filter", ""))
        ctx["interfaces"] = ctx.get("interfaces", 0) + 1

    # ── rng ──
    for rng in devices.findall("rng"):
        be = rng.find("backend")
        bm = _attr(be, "model", "random")
        bv = (be.text or "").strip() if be is not None else ""
        if bm != "random" or (bv and bv != "/dev/urandom"):
            out.append(finding("DOM-018", path, tag + f"backend model={bm} {bv or ''}".strip(), line=L("<rng")))

    # ── memballoon ──
    mb = devices.find("memballoon")
    if mb is not None and mb.get("model") == "none":
        out.append(finding("DOM-019", path, tag + "memballoon model='none'", line=L("memballoon")))
    return out
