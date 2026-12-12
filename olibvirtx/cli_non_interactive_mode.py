from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional

from .identity_constants import __version__, __website__
from .audit_engine import run_audit
from .colour_design_system import no_color, set_no_color
from .config import CONFIG
from .finding_model import SEVERITIES
from .hardened_templates import TEMPLATES
from .render_terminal import render_report
from .report_exporters import EXPORTERS, export
from .rule_views import explain_rule_text, list_rules_text
from .scoring import gate
from .self_test import run_demo

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════


_EPILOG = """examples:
  OLibvirtX --root /                          audit live host (read-only)
  OLibvirtX --scan                            same as --root /
  OLibvirtX --root ./hv-backup --format sarif -o olx.sarif
  OLibvirtX --libvirtd libvirtd.conf --qemu-conf qemu.conf
  OLibvirtX --domain vm1.xml --domain vm2.xml --min-severity medium
  OLibvirtX --root / --fail-on high           exit 2 on high+ findings
  OLibvirtX --list-rules | --explain DOM-012
  OLibvirtX --template qemu                   print hardened qemu.conf
  OLibvirtX --demo                            self-test (exit 3 on failure)

exit codes: 0 ok, 1 error, 2 --fail-on threshold hit, 3 self-test failure
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OLibvirtX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Offline KVM/QEMU/libvirt hypervisor configuration & domain XML auditor.")
    parser.add_argument("--libvirtd", action="append", metavar="FILE", default=[],
                        help="libvirtd.conf (or virtqemud.conf) to audit; repeatable")
    parser.add_argument("--qemu-conf", action="append", metavar="FILE", default=[],
                        help="qemu.conf to audit; repeatable")
    parser.add_argument("--domain", action="append", metavar="FILE", default=[],
                        help="domain/pool/network/nwfilter/secret XML; repeatable")
    parser.add_argument("--root", metavar="DIR", help="auto-discover artefacts under DIR")
    parser.add_argument("--scan", action="store_true", help="audit the local host (--root /)")
    parser.add_argument("--min-severity", choices=SEVERITIES, default=None,
                        help="hide findings below this severity")
    parser.add_argument("--fail-on", choices=SEVERITIES + ["none"], default=None,
                        help="exit 2 if any finding at/above this severity")
    parser.add_argument("--format", choices=list(EXPORTERS) + ["term"], default="term",
                        help="output format (default: coloured terminal)")
    parser.add_argument("-o", "--output", metavar="FILE", help="write report to FILE")
    parser.add_argument("--score", action="store_true", help="print score/grade only")
    parser.add_argument("--list-rules", action="store_true", help="list all rules")
    parser.add_argument("--explain", metavar="RULE", help="explain one rule")
    parser.add_argument("--template", choices=list(TEMPLATES), help="print a hardened template")
    parser.add_argument("--demo", action="store_true", help="run self-test with temp fixtures")
    parser.add_argument("--no-perms", action="store_true", help="skip on-disk permission checks")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("-q", "--quiet", action="store_true", help="table view, no details")
    parser.add_argument("--version", action="version",
                        version=f"OLibvirtX {__version__} — Professional Edition ({__website__})")
    a = parser.parse_args(argv)
    if a.no_color:
        set_no_color(True)
    if a.no_perms:
        CONFIG["check_perms"] = False
    if a.list_rules:
        print(list_rules_text()); return 0
    if a.explain:
        t = explain_rule_text(a.explain)
        if not t:
            print(f"[ERROR] unknown rule {a.explain}", file=sys.stderr); return 1
        print(t); return 0
    if a.template:
        return _emit(TEMPLATES[a.template][1], a.output)
    if a.demo:
        return run_demo(verbose=not a.quiet)
    root = "/" if a.scan else a.root
    if root and not Path(root).is_dir():
        print(f"[ERROR] not a directory: {root}", file=sys.stderr); return 1
    for f in a.libvirtd + a.qemu_conf + a.domain:
        if not Path(f).is_file():
            print(f"[ERROR] not a file: {f}", file=sys.stderr); return 1
    if not (root or a.libvirtd or a.qemu_conf or a.domain):
        parser.print_help(); return 1
    minimum = a.min_severity or CONFIG.get("min_severity", "info")
    fail_on = a.fail_on or CONFIG.get("fail_on", "none")
    rep = run_audit(libvirtd=a.libvirtd, qemu_conf=a.qemu_conf, xml_files=a.domain, root=root,
                    progress=(a.format == "term" and not a.output))
    if not rep["scanned"]:
        print("[!] no libvirt artefacts found", file=sys.stderr)
    if a.score:
        sc = rep["score"]
        print(f"score={sc['score']} grade={sc['grade']} " +
              " ".join(f"{k}={v}" for k, v in sc["counts"].items()))
    elif a.format == "term" and not a.output:
        render_report(rep, minimum, verbose=not a.quiet)
    else:
        fmt = "txt" if a.format == "term" else a.format
        rc = _emit(export(rep, fmt, minimum), a.output)
        if rc:
            return rc
    if gate(rep["findings"], fail_on):
        print(f"[FAIL] findings at or above '{fail_on}' present", file=sys.stderr)
        return 2
    return 0
