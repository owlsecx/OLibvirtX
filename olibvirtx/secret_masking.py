from __future__ import annotations

import re
from typing import Any

# ═══════════════════════════════════════════════════════════════
# SECRET MASKING
# ═══════════════════════════════════════════════════════════════


_SECRET_KEYS_RE = re.compile(
    r"(passw(?:or)?d|passwd|pass|pwd|secret|token|api[_-]?key|apikey|auth[_-]?key|"
    r"private[_-]?key|access[_-]?key|chpasswd|hashed_passwd|plain_text_passwd|ssh_authorized_keys|"
    r"credential|ticket)", re.I)

def mask(value: Any) -> str:
    """Never reveal a secret: return a fixed-shape placeholder with length only."""
    s = "" if value is None else str(value)
    if not s:
        return "<empty>"
    return f"****(len={len(s)})"

_KV_SECRET_RE = re.compile(
    r"(?P<k>[A-Za-z0-9_.\-]*(?:passw(?:or)?d|passwd|pwd|secret|token|apikey|api_key|key|"
    r"chpasswd|ticket|credential)[A-Za-z0-9_.\-]*)\s*(?P<sep>[=:])\s*(?P<v>\"[^\"]*\"|'[^']*'|[^\s,;]+)",
    re.I)

def mask_inline(text: str) -> str:
    """Mask every key=value / key: value secret inside a free-text string."""
    if not text:
        return text
    def _rep(m: "re.Match[str]") -> str:
        v = m.group("v").strip("\"'")
        return m.group("k") + m.group("sep") + mask(v)
    out = _KV_SECRET_RE.sub(_rep, text)
    out = re.sub(r"(-----BEGIN [A-Z ]*PRIVATE KEY-----).*?(-----END [A-Z ]*PRIVATE KEY-----)",
                 r"\1****\2", out, flags=re.S)
    out = re.sub(r"(ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp\d+)\s+[A-Za-z0-9+/=]{16,}",
                 r"\1 ****", out)
    out = re.sub(r"\$(?:1|5|6|y|2[aby])\$[^\s\"',;]{8,}", "****(hash)", out)
    return out

def shorten(s: str, n: int = 120) -> str:
    s = " ".join(str(s).split())
    return s if len(s) <= n else s[: n - 1] + "…"
