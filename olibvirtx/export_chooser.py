from __future__ import annotations

from datetime import datetime
from typing import Any, Dict

from .colour_design_system import C, color
from .report_exporters import EXPORTERS, export
from .save_clipboard import offer_clipboard, offer_save

# ═══════════════════════════════════════════════════════════════
# EXPORT CHOOSER
# ═══════════════════════════════════════════════════════════════


def offer_export(rep: Dict[str, Any], minimum: str = "info") -> None:
    """Format picker → save chooser."""
    print()
    if input(color("  [»] Export report? [y/N]: ", C.YELLOW)).strip().lower() != "y":
        return
    print()
    for i, k in enumerate(EXPORTERS, 1):
        print(f"  {color('[' + str(i) + ']', C.GREEN)}  {k.upper()}")
    fmt_i = input(color("  [»] Format [1]: ", C.CYAN)).strip() or "1"
    keys = list(EXPORTERS)
    fmt = keys[int(fmt_i) - 1] if fmt_i.isdigit() and 1 <= int(fmt_i) <= len(keys) else "txt"
    ts = datetime.now().strftime("%Y%m%d-%H%M%S")
    data = export(rep, fmt, minimum)
    offer_save(data, f"olibvirtx-{ts}{EXPORTERS[fmt][1]}", ask_first=False)
    offer_clipboard(data)
