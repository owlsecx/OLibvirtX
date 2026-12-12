from __future__ import annotations

import os
import re
import stat
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Optional, Tuple

from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# SAFE FILE / XML ACCESS (read-only)
# ═══════════════════════════════════════════════════════════════


_DTD_RE = re.compile(r"<!\s*(DOCTYPE|ENTITY)", re.I)
QEMU_NS = "http://libvirt.org/schemas/domain/qemu/1.0"

class UnsafeXML(Exception):
    pass

def read_text(path: str) -> Optional[str]:
    try:
        p = Path(path)
        if not p.is_file():
            return None
        if p.stat().st_size > int(CONFIG.get("max_file_bytes", 4 * 1024 * 1024)):
            return None
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None

def safe_xml(text: str) -> ET.Element:
    """Parse XML after refusing any DTD / entity declaration."""
    if _DTD_RE.search(text):
        raise UnsafeXML("DOCTYPE/ENTITY declarations are not allowed")
    if re.search(r"&(?!(amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)[A-Za-z_]", text):
        raise UnsafeXML("undeclared entity reference")
    return ET.fromstring(text)

def strip_ns(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag

def file_mode(path: str) -> Optional[int]:
    try:
        return stat.S_IMODE(os.stat(path).st_mode)
    except OSError:
        return None

def file_owner(path: str) -> Tuple[Optional[int], Optional[int]]:
    try:
        st = os.stat(path)
        return st.st_uid, st.st_gid
    except OSError:
        return None, None

def perm_str(mode: Optional[int]) -> str:
    return "?" if mode is None else f"{mode:04o}"

def parse_octal(v: Any) -> Optional[int]:
    s = str(v).strip().strip("\"'")
    if re.fullmatch(r"0?[0-7]{3,4}", s):
        return int(s, 8)
    return None

def is_any_addr(addr: str) -> bool:
    a = (addr or "").strip().strip("[]").lower()
    return a in ("0.0.0.0", "::", "0:0:0:0:0:0:0:0", "*", "any", "") and addr is not None and addr.strip() != ""

def is_loopback(addr: str) -> bool:
    a = (addr or "").strip().strip("[]").lower()
    return a.startswith("127.") or a in ("::1", "localhost")

def truthy(v: Any) -> bool:
    if isinstance(v, int):
        return v != 0
    return str(v).strip().strip("\"'").lower() in ("1", "yes", "true", "on")

def map_path(root: Optional[str], abs_path: str) -> str:
    """Map an absolute path from a config into the audited root tree."""
    if not root or root == "/":
        return abs_path
    return str(Path(root) / abs_path.lstrip("/"))

def _ctx_line(text: str, needle: str) -> int:
    if not needle:
        return 0
    idx = text.find(needle)
    return text.count("\n", 0, idx) + 1 if idx >= 0 else 0
