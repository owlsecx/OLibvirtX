from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List

from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# DISCOVERY
# ═══════════════════════════════════════════════════════════════


_XML_DIRS = [
    "etc/libvirt/qemu", "etc/libvirt/qemu/networks", "etc/libvirt/qemu/autostart",
    "etc/libvirt/storage", "etc/libvirt/storage/autostart", "etc/libvirt/nwfilter",
    "etc/libvirt/secrets", "etc/libvirt/network", "run/libvirt/qemu",
    "var/lib/libvirt/dumps", "var/lib/libvirt/qemu/xml",
]

def classify_xml(text: str) -> str:
    m = re.search(r"<\s*([A-Za-z_][\w:.-]*)", re.sub(r"<\?.*?\?>|<!--.*?-->", "", text, flags=re.S))
    if not m:
        return "unknown"
    tag = m.group(1).split(":")[-1]
    return tag if tag in ("domain", "pool", "secret", "network", "filter", "volume", "domainsnapshot") else "unknown"

def discover(root: str) -> Dict[str, List[str]]:
    """Walk a filesystem root (or extracted tree) and bucket libvirt artefacts."""
    r = Path(root)
    found: Dict[str, List[str]] = {"libvirtd": [], "qemu": [], "xml": [], "apparmor": [], "selinux": []}
    for name in ("libvirtd.conf", "virtqemud.conf", "virtproxyd.conf", "virtnetworkd.conf", "virtstoraged.conf"):
        p = r / "etc/libvirt" / name
        if p.is_file():
            found["libvirtd"].append(str(p))
    q = r / "etc/libvirt/qemu.conf"
    if q.is_file():
        found["qemu"].append(str(q))
    seen = set()
    limit = int(CONFIG.get("max_files", 600))
    for d in _XML_DIRS:
        dp = r / d
        if not dp.is_dir():
            continue
        try:
            for f in sorted(dp.iterdir()):
                if f.is_file() and f.suffix.lower() == ".xml" and str(f) not in seen:
                    seen.add(str(f)); found["xml"].append(str(f))
                    if len(seen) >= limit:
                        break
        except OSError:
            continue
    aa = r / "etc/apparmor.d"
    for sub in ("libvirt", "abstractions"):
        dp = aa / sub
        if dp.is_dir():
            try:
                for f in sorted(dp.iterdir()):
                    if f.is_file() and (sub == "libvirt" or "libvirt" in f.name):
                        found["apparmor"].append(str(f))
            except OSError:
                pass
    for f in ("usr.sbin.libvirtd", "usr.lib.libvirt.virt-aa-helper"):
        if (aa / f).is_file():
            found["apparmor"].append(str(aa / f))
    se = r / "etc/selinux/config"
    if se.is_file():
        found["selinux"].append(str(se))
    return found
