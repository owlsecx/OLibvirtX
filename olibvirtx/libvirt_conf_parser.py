from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

# ═══════════════════════════════════════════════════════════════
# LIBVIRT CONF PARSER  (libvirtd.conf / qemu.conf syntax)
# ═══════════════════════════════════════════════════════════════


class ConfError(Exception):
    pass

class ConfFile:
    """Parsed libvirt-style config: key = int | "string" | [ "list", ... ]."""

    def __init__(self, path: str, text: str) -> None:
        self.path = path
        self.values: Dict[str, Any] = {}
        self.lines: Dict[str, int] = {}
        self.errors: List[str] = []
        self._parse(text)

    def _parse(self, text: str) -> None:
        i, n, line = 0, len(text), 1
        def skip_ws_comments() -> None:
            nonlocal i, line
            while i < n:
                ch = text[i]
                if ch == "\n":
                    line += 1; i += 1
                elif ch in " \t\r":
                    i += 1
                elif ch == "#":
                    while i < n and text[i] != "\n":
                        i += 1
                else:
                    break
        def read_string() -> str:
            nonlocal i, line
            quote = text[i]; i += 1
            buf: List[str] = []
            while i < n and text[i] != quote:
                if text[i] == "\\" and i + 1 < n:
                    buf.append(text[i + 1]); i += 2; continue
                if text[i] == "\n":
                    line += 1
                buf.append(text[i]); i += 1
            if i >= n:
                raise ConfError(f"line {line}: unterminated string")
            i += 1
            return "".join(buf)
        def read_scalar() -> Any:
            nonlocal i
            if i < n and text[i] in "\"'":
                return read_string()
            m = re.match(r"-?(0x[0-9a-fA-F]+|\d+)", text[i:])
            if m:
                i += m.end()
                tok = m.group(0)
                return int(tok, 16) if "x" in tok.lower() else int(tok)
            m = re.match(r"[A-Za-z_][A-Za-z0-9_]*", text[i:])
            if m:
                i += m.end()
                return m.group(0)
            raise ConfError(f"line {line}: unexpected token {text[i:i+10]!r}")
        def read_value() -> Any:
            nonlocal i
            skip_ws_comments()
            if i < n and text[i] == "[":
                i += 1
                items: List[Any] = []
                while True:
                    skip_ws_comments()
                    if i < n and text[i] == "]":
                        i += 1; break
                    items.append(read_scalar())
                    skip_ws_comments()
                    if i < n and text[i] == ",":
                        i += 1; continue
                    skip_ws_comments()
                    if i < n and text[i] == "]":
                        i += 1; break
                    raise ConfError(f"line {line}: expected ',' or ']' in list")
                return items
            return read_scalar()
        while True:
            skip_ws_comments()
            if i >= n:
                break
            m = re.match(r"[A-Za-z_][A-Za-z0-9_.]*", text[i:])
            if not m:
                self.errors.append(f"line {line}: cannot parse near {text[i:i+20]!r}")
                while i < n and text[i] != "\n":
                    i += 1
                continue
            key = m.group(0); i += m.end()
            kline = line
            skip_ws_comments()
            if i >= n or text[i] != "=":
                self.errors.append(f"line {line}: expected '=' after {key}")
                while i < n and text[i] != "\n":
                    i += 1
                continue
            i += 1
            try:
                val = read_value()
            except ConfError as e:
                self.errors.append(str(e))
                while i < n and text[i] != "\n":
                    i += 1
                continue
            self.values[key] = val
            self.lines[key] = kline

    def has(self, key: str) -> bool:
        return key in self.values

    def get(self, key: str, default: Any = None) -> Any:
        return self.values.get(key, default)

    def get_int(self, key: str, default: Optional[int] = None) -> Optional[int]:
        v = self.values.get(key, default)
        if isinstance(v, int):
            return v
        if isinstance(v, str) and re.fullmatch(r"-?\d+", v.strip()):
            return int(v.strip())
        return default

    def get_str(self, key: str, default: str = "") -> str:
        v = self.values.get(key)
        if v is None:
            return default
        if isinstance(v, list):
            return ",".join(str(x) for x in v)
        return str(v)

    def get_list(self, key: str) -> Optional[List[str]]:
        if key not in self.values:
            return None
        v = self.values[key]
        if isinstance(v, list):
            return [str(x) for x in v]
        return [str(v)]

    def line(self, key: str) -> int:
        return self.lines.get(key, 0)
