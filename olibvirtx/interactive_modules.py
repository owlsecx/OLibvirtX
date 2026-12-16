from __future__ import annotations

import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .identity_constants import __author__, __version__, __website__
from .audit_engine import run_audit
from .banner import banner
from .colour_design_system import C, clear, color, no_color, pause, terminal_width
from .config import CONFIG, _CONFIG_FILE, save_config
from .discovery import discover
from .export_chooser import offer_export
from .finding_model import SEVERITIES, sev_label
from .hardened_templates import TEMPLATES
from .render_terminal import render_report
from .rule_catalog import RULES
from .rule_views import explain_rule_text, rules_table
from .save_clipboard import offer_clipboard, offer_save
from .self_test import run_demo
from .ui_primitives import ask, err, hint, info, menu_choice, ok, print_header, spinner_run, table, warn, wrap_print

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════


_LAST: Dict[str, Any] = {}

def _ask_path(prompt: str, must_dir: bool = False) -> Optional[str]:
    p = ask(prompt).strip().strip("'\"")
    if not p:
        err("No path entered."); return None
    pp = Path(p).expanduser()
    if must_dir and not pp.is_dir():
        err(f"Not a directory: {pp}"); return None
    if not must_dir and not pp.is_file():
        err(f"Not a file: {pp}"); return None
    return str(pp)

def _show(rep: Dict[str, Any]) -> None:
    _LAST["report"] = rep
    render_report(rep, CONFIG.get("min_severity", "info"))
    offer_export(rep, CONFIG.get("min_severity", "info"))

def module_root() -> None:
    print_header("Audit Root Tree (auto-discover)")
    hint("Point at / for the live host or at an extracted /etc tree from a hypervisor backup.")
    d = _ask_path("Root directory", must_dir=True)
    if not d:
        return
    found = discover(d)
    for k, v in found.items():
        info(f"{k:<9}: {len(v)} file(s)")
    if not any(found.values()):
        warn("No libvirt artefacts discovered."); return
    rep = spinner_run(lambda: run_audit(root=d), "auditing")
    _show(rep)

def module_scan_live() -> None:
    print_header("Scan Local Host (read-only)")
    if not Path("/etc/libvirt").is_dir():
        warn("/etc/libvirt not found on this host.")
        return
    if os.geteuid() != 0 if hasattr(os, "geteuid") else False:
        warn("Not root — some files (qemu.conf, secrets) may be unreadable.")
    rep = spinner_run(lambda: run_audit(root="/"), "auditing /")
    _show(rep)

def module_libvirtd() -> None:
    print_header("Audit libvirtd.conf")
    p = _ask_path("Path to libvirtd.conf")
    if p:
        _show(run_audit(libvirtd=[p]))

def module_qemu() -> None:
    print_header("Audit qemu.conf")
    p = _ask_path("Path to qemu.conf")
    if p:
        _show(run_audit(qemu_conf=[p]))

def module_domain() -> None:
    print_header("Audit Domain / Libvirt XML")
    hint("Domain, pool, network, nwfilter and secret XML are auto-detected. Comma-separate several.")
    raw = ask("XML file(s)")
    files = [str(Path(x.strip().strip("'\"")).expanduser()) for x in raw.split(",") if x.strip()]
    files = [f for f in files if Path(f).is_file()]
    if not files:
        err("No readable files."); return
    _show(run_audit(xml_files=files))

def module_rules() -> None:
    print_header(f"Rule Catalogue ({len(RULES)} rules)")
    areas = sorted({r["area"] for r in RULES.values()})
    info("Areas: " + ", ".join(areas))
    a = ask("Filter by area (blank = all)").lower()
    rows = [[r[0], sev_label(r[1]), r[3], r[4], r[5]] for r in rules_table(a)]
    table(["Rule", "Severity", "CWE", "MITRE", "Title"], rows, max_col=60)

def module_explain() -> None:
    print_header("Explain Rule")
    rid = ask("Rule id (e.g. QEM-004)").upper()
    t = explain_rule_text(rid)
    if not t:
        err(f"Unknown rule {rid}"); return
    for ln in t.splitlines():
        print("  " + ln)

def module_templates() -> None:
    print_header("Hardened Templates")
    keys = list(TEMPLATES)
    opts = {str(i): f"{k:<9} → {TEMPLATES[k][0]}" for i, k in enumerate(keys, 1)}
    ch = menu_choice(opts, "Template")
    if not ch:
        return
    fname, body = TEMPLATES[keys[int(ch) - 1]]
    print()
    print(color(body, C.GREEN))
    offer_save(body, fname)
    offer_clipboard(body)

def module_last() -> None:
    print_header("Last Report")
    rep = _LAST.get("report")
    if not rep:
        warn("No audit run yet in this session."); return
    render_report(rep, CONFIG.get("min_severity", "info"), verbose=False)
    offer_export(rep, CONFIG.get("min_severity", "info"))

def module_demo() -> None:
    run_demo(verbose=True)

def module_settings() -> None:
    print_header("Settings")
    info(f"Config file: {_CONFIG_FILE}")
    for k, v in CONFIG.items():
        print(f"  {color(k, C.CYAN):<32} {color(str(v), C.WHITE)}")
    print()
    k = ask("Key to change (blank = back)")
    if not k:
        return
    if k not in CONFIG:
        err("Unknown key."); return
    cur = CONFIG[k]
    v = ask(f"New value for {k}", str(cur))
    try:
        if isinstance(cur, bool):
            nv: Any = v.lower() in ("1", "y", "yes", "true", "on")
        elif isinstance(cur, int):
            nv = int(v)
        else:
            nv = v
    except ValueError:
        err("Invalid value."); return
    if k in ("min_severity", "fail_on") and nv not in SEVERITIES + ["none"]:
        err("Must be one of: " + ", ".join(SEVERITIES + ["none"])); return
    CONFIG[k] = nv
    if save_config(CONFIG):
        ok(f"{k} = {nv}")

def module_about() -> None:
    print_header("About OLibvirtX")
    wrap_print("OLibvirtX is an offline, read-only auditor for KVM/QEMU hypervisors managed by libvirt. "
               "It reviews libvirtd.conf, qemu.conf, domain/pool/network/nwfilter/secret XML and "
               "AppArmor/SELinux posture, mapping each issue to CWE, MITRE ATT&CK and CIS-style "
               "controls with concrete remediation.", indent=4, clr=C.WHITE)
    print()
    info("Never connects to libvirtd, never decrypts secrets, never modifies files.")
    info("XML with DOCTYPE/ENTITY declarations is refused before parsing.")
    info(f"Rules: {len(RULES)}   Version {__version__}   Author {__author__}   {__website__}")
    info("Licence: GPL-3.0")

_MENU_ITEMS: List[Tuple[str, str, str, str]] = [
    ("1", C.GREEN,   "Audit Root Tree",   "auto-discover /etc/libvirt, apparmor, selinux"),
    ("2", C.GREEN,   "Scan Local Host",   "read-only audit of /"),
    ("3", C.GREEN,   "libvirtd.conf",     "daemon listeners, auth, sockets, TLS"),
    ("4", C.GREEN,   "qemu.conf",         "emulator user, sVirt, consoles, TLS"),
    ("5", C.GREEN,   "Domain / XML",      "domain, pool, network, secret XML"),
    ("6", C.CYAN,    "Last Report",       "re-display + export"),
    ("7", C.CYAN,    "Rule Catalogue",    "CWE / MITRE / CIS mapping"),
    ("8", C.CYAN,    "Explain Rule",      "details for one rule"),
    ("9", C.CYAN,    "Hardened Templates", "baseline configs & XML"),
    ("D", C.MAGENTA, "Self-Test Demo",    "weak vs hardened fixtures"),
    ("S", C.YELLOW,  "Settings",          ""),
    ("A", C.YELLOW,  "About",             ""),
    ("X", C.RED,     "Exit",              ""),
]

_DISPATCH: Dict[str, Any] = {
    "1": module_root, "2": module_scan_live, "3": module_libvirtd, "4": module_qemu,
    "5": module_domain, "6": module_last, "7": module_rules, "8": module_explain,
    "9": module_templates, "D": module_demo, "S": module_settings, "A": module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            try:
                pause()
            except EOFError:
                print(); sys.exit(0)
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
