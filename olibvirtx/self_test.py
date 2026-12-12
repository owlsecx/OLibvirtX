from __future__ import annotations

import io
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

from .analyze_pools_secrets import audit_nwfilter
from .audit_engine import run_audit
from .colour_design_system import C, color
from .config import CONFIG
from .finding_model import sev_label
from .hardened_templates import TEMPLATE_DOMAIN, TEMPLATE_LIBVIRTD, TEMPLATE_NETWORK, TEMPLATE_NWFILTER, TEMPLATE_POOL, TEMPLATE_QEMU, TEMPLATE_SECRET
from .render_terminal import render_report
from .report_exporters import EXPORTERS, export
from .rule_views import list_rules_text
from .safe_file_xml import safe_xml
from .scoring import filter_findings, gate
from .secret_masking import shorten
from .ui_primitives import err, hint, info, ok, print_header, section, spinner_run, table

# ═══════════════════════════════════════════════════════════════
# SELF-TEST — DEMO FIXTURES
# ═══════════════════════════════════════════════════════════════


# Fake secrets used only by the self-test; they must never appear in any output.
_DEMO_SECRETS = [
    "Wk9pw", "Sp1ceKey", "VncP@ss77", "Sup3rS3cret!", "Cl0udT0k3n", "tok_9f8e7d6c5b4a3210",
    "L3akyDesc!", "c2VjcmV0LWx1a3Mta2V5",
]

_WEAK_LIBVIRTD = """# weak libvirtd.conf (demo)
listen_tls = 1
listen_tcp = 1
tcp_port = "16599"
listen_addr = "0.0.0.0"
auth_tcp = "none"
auth_tls = "none"
auth_unix_rw = "none"
unix_sock_group = "users"
unix_sock_rw_perms = "0777"
unix_sock_admin_perms = "0770"
mdns_adv = 1
tls_no_verify_certificate = 1
tls_no_sanity_certificate = 1
tls_priority = "NORMAL:+VERS-TLS1.0"
access_drivers = [ ]
max_anonymous_clients = 500
audit_level = 0
log_level = 1
"""

_WEAK_QEMU = """# weak qemu.conf (demo)
user = "root"
group = "root"
clear_emulator_capabilities = 0
security_driver = "none"
security_default_confined = 0
security_require_confined = 0
namespaces = [ ]
nbd_tls = 0
chardev_tls = 0
default_tls_x509_verify = 0
seccomp_sandbox = 0
relaxed_acs_check = 1
cgroup_device_acl = [
    "/dev/null", "/dev/full", "/dev/zero",
    "/dev/random", "/dev/urandom", "/dev/kvm",
    "/dev/mem", "/dev/sda"
]
vnc_listen = "0.0.0.0"
vnc_password = "Wk9pw"
vnc_tls = 0
spice_listen = "0.0.0.0"
spice_tls = 0
save_image_format = "raw"
dump_image_format = "raw"
"""

_WEAK_DOMAIN_A = """<domain type='kvm' xmlns:qemu='http://libvirt.org/schemas/domain/qemu/1.0'>
  <name>weak-a</name>
  <memory unit='GiB'>2</memory>
  <os>
    <type arch='x86_64'>hvm</type>
    <kernel>/var/lib/libvirt/boot/vmlinuz</kernel>
    <cmdline>console=ttyS0 rootpw=Sup3rS3cret! ds=nocloud-net;s=http://admin:Cl0udT0k3n@10.0.0.5/</cmdline>
  </os>
  <features><acpi/><apic/><kvm><hidden state='on'/></kvm></features>
  <on_crash>coredump-restart</on_crash>
  <devices>
    <emulator>/opt/qemu/bin/qemu-wrapper.sh</emulator>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2'/>
      <source file='/var/lib/libvirt/images/weak-a.qcow2'/>
      <target dev='vda' bus='virtio'/>
    </disk>
    <disk type='file' device='disk'>
      <source file='/tmp/scratch.img'/>
      <target dev='vdb' bus='virtio'/>
    </disk>
    <disk type='block' device='disk'>
      <driver name='qemu' type='raw' cache='writeback'/>
      <source dev='/dev/sdb'/>
      <target dev='vdc' bus='virtio'/>
      <shareable/>
    </disk>
    <disk type='network' device='disk'>
      <source protocol='nbd' name='export1'><host name='10.0.0.9' port='10809'/></source>
      <target dev='vdd' bus='virtio'/>
    </disk>
    <disk type='file' device='disk'>
      <source file='/var/lib/libvirt/images/enc.qcow2'>
        <encryption format='luks'><secret type='passphrase' uuid='deadbeef-0000-4000-8000-000000000001'/></encryption>
      </source>
      <target dev='vde' bus='virtio'/>
    </disk>
    <filesystem type='mount' accessmode='passthrough'>
      <source dir='/etc'/><target dir='hostetc'/>
    </filesystem>
    <hostdev mode='subsystem' type='pci' managed='yes'>
      <source><address domain='0x0000' bus='0x03' slot='0x00' function='0x0'/></source>
    </hostdev>
    <hostdev mode='subsystem' type='usb'>
      <source><vendor id='0x1050'/><product id='0x0407'/></source>
    </hostdev>
    <redirdev bus='usb' type='spicevmc'/>
    <channel type='spicevmc'><target type='virtio' name='com.redhat.spice.0'/></channel>
    <graphics type='spice' port='5901' passwd='VncP@ss77' listen='0.0.0.0'/>
    <serial type='tcp'>
      <source mode='bind' host='0.0.0.0' service='4555'/>
      <protocol type='telnet'/>
    </serial>
    <interface type='direct'>
      <mac address='52:54:00:aa:00:01'/>
      <source dev='eth0' mode='passthrough'/>
    </interface>
    <interface type='ethernet'>
      <mac address='52:54:00:aa:00:02'/>
      <script path='/etc/qemu-ifup'/>
    </interface>
    <rng model='virtio'><backend model='egd' type='tcp'><source mode='connect' host='10.0.0.7' service='708'/></backend></rng>
    <memballoon model='none'/>
  </devices>
  <seclabel type='none'/>
  <qemu:commandline>
    <qemu:arg value='-monitor'/>
    <qemu:arg value='tcp:0.0.0.0:4444,server,nowait'/>
    <qemu:arg value='-netdev'/>
    <qemu:arg value='user,id=n9,hostfwd=tcp::2222-:22'/>
    <qemu:arg value='-sandbox'/>
    <qemu:arg value='off'/>
    <qemu:env name='API_TOKEN' value='tok_9f8e7d6c5b4a3210'/>
  </qemu:commandline>
</domain>
"""

_WEAK_DOMAIN_B = """<domain type='kvm'>
  <name>weak-b</name>
  <memory unit='GiB'>1</memory>
  <os><type arch='x86_64'>hvm</type></os>
  <devices>
    <emulator>/usr/bin/qemu-system-x86_64</emulator>
    <interface type='bridge'>
      <mac address='52:54:00:bb:00:01'/>
      <source bridge='br0'/>
    </interface>
    <graphics type='vnc' port='5900' listen='0.0.0.0'/>
    <rng model='virtio'><backend model='random'>/dev/random</backend></rng>
  </devices>
  <seclabel type='static' model='selinux' relabel='no'>
    <label>system_u:system_r:unconfined_t:s0</label>
  </seclabel>
</domain>
"""

_WEAK_DOMAIN_C = """<domain type='kvm'>
  <name>weak-c</name>
  <memory unit='GiB'>1</memory>
  <os><type arch='x86_64'>hvm</type></os>
  <devices><emulator>/usr/bin/qemu-system-x86_64</emulator></devices>
</domain>
"""

_EVIL_XML = """<?xml version="1.0"?>
<!DOCTYPE domain [ <!ENTITY lol "lol"> <!ENTITY lol2 "&lol;&lol;&lol;&lol;"> ]>
<domain type='kvm'><name>&lol2;</name></domain>
"""

_WEAK_POOL_TMP = """<pool type='dir'>
  <name>tmp-pool</name>
  <target><path>/tmp/vmpool</path><permissions><mode>0777</mode></permissions></target>
</pool>
"""

_WEAK_POOL_SRV = """<pool type='dir'>
  <name>srv-pool</name>
  <target><path>/srv/vms</path></target>
</pool>
"""

_WEAK_POOL_ISCSI = """<pool type='iscsi'>
  <name>san</name>
  <source><host name='10.0.0.20'/><device path='iqn.2026-10.org.owl:san'/></source>
  <target><path>/dev/disk/by-path</path></target>
</pool>
"""

_WEAK_SECRET = """<secret ephemeral='no' private='no'>
  <uuid>0badc0de-1111-4222-8333-444455556666</uuid>
  <description>luks for weak-a, password: L3akyDesc!</description>
  <usage type='volume'><volume>/var/lib/libvirt/images/weak-a.qcow2</volume></usage>
</secret>
"""

_WEAK_NETWORK = """<network>
  <name>open-net</name>
  <forward mode='open'/>
  <ip address='10.10.0.1' netmask='255.255.255.0'/>
</network>
"""

_WEAK_AA = """# libvirt TEMPLATE (demo, weak)
profile LIBVIRT_TEMPLATE flags=(attach_disconnected,complain) {
  /** rwk,
  capability sys_admin,
}
"""

_WEAK_NWFILTER = """<filter name='allow-everything' chain='root'>
  <rule action='accept' direction='inout' priority='-1000'/>
</filter>
"""

_EXPECTED_WEAK = [
    "LVD-001", "LVD-002", "LVD-003", "LVD-004", "LVD-005", "LVD-006", "LVD-007", "LVD-008",
    "LVD-009", "LVD-010", "LVD-012", "LVD-013", "LVD-014", "LVD-015", "LVD-016", "LVD-018", "LVD-019",
    "QEM-001", "QEM-002", "QEM-003", "QEM-004", "QEM-005", "QEM-006", "QEM-007", "QEM-009",
    "QEM-010", "QEM-011", "QEM-012", "QEM-013", "QEM-014", "QEM-015", "QEM-016", "QEM-017",
    "QEM-018", "QEM-019", "QEM-020", "QEM-021", "QEM-022", "QEM-023",
    "DOM-001", "DOM-002", "DOM-003", "DOM-004", "DOM-005", "DOM-006", "DOM-007", "DOM-008",
    "DOM-009", "DOM-010", "DOM-011", "DOM-012", "DOM-013", "DOM-014", "DOM-015", "DOM-016",
    "DOM-017", "DOM-018", "DOM-019", "DOM-020", "DOM-021", "DOM-022", "DOM-023", "DOM-024",
    "DOM-025", "DOM-026", "DOM-027", "DOM-028", "DOM-029", "DOM-030", "DOM-031", "DOM-032",
    "MAC-002", "MAC-003", "MAC-004",
    "POOL-001", "POOL-002", "POOL-003", "POOL-004",
    "SEC-001", "SEC-002", "SEC-003", "SEC-004",
    "NET-001", "FS-001", "FS-002",
]

def _w(path: Path, text: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    os.chmod(path, mode)

def build_weak_tree(base: Path) -> None:
    e = base / "etc/libvirt"
    _w(e / "libvirtd.conf", _WEAK_LIBVIRTD)
    _w(e / "qemu.conf", _WEAK_QEMU, 0o644)
    _w(e / "qemu/weak-a.xml", _WEAK_DOMAIN_A, 0o644)
    _w(e / "qemu/weak-b.xml", _WEAK_DOMAIN_B, 0o600)
    _w(e / "qemu/weak-c.xml", _WEAK_DOMAIN_C, 0o600)
    _w(e / "qemu/evil.xml", _EVIL_XML, 0o600)
    _w(e / "qemu/broken.xml", "<domain type='kvm'><name>broken</name>", 0o600)
    _w(e / "qemu/networks/open-net.xml", _WEAK_NETWORK, 0o600)
    _w(e / "storage/tmp-pool.xml", _WEAK_POOL_TMP, 0o600)
    _w(e / "storage/srv-pool.xml", _WEAK_POOL_SRV, 0o600)
    _w(e / "storage/san.xml", _WEAK_POOL_ISCSI, 0o600)
    _w(e / "secrets/0badc0de-1111-4222-8333-444455556666.xml", _WEAK_SECRET, 0o600)
    _w(e / "secrets/0badc0de-1111-4222-8333-444455556666.base64", "c2VjcmV0LWx1a3Mta2V5\n", 0o644)
    _w(base / "var/lib/libvirt/images/weak-a.qcow2", "QFI\xfb demo image\n", 0o666)
    (base / "srv/vms").mkdir(parents=True, exist_ok=True)
    os.chmod(base / "srv/vms", 0o777)
    _w(base / "etc/apparmor.d/libvirt/TEMPLATE.qemu", _WEAK_AA)
    _w(base / "etc/selinux/config", "SELINUX=permissive\nSELINUXTYPE=targeted\n")

def build_hardened_tree(base: Path) -> None:
    e = base / "etc/libvirt"
    _w(e / "libvirtd.conf", TEMPLATE_LIBVIRTD, 0o644)
    _w(e / "qemu.conf", TEMPLATE_QEMU, 0o600)
    _w(e / "qemu/hardened-guest.xml", TEMPLATE_DOMAIN, 0o600)
    _w(e / "qemu/networks/default.xml", TEMPLATE_NETWORK, 0o600)
    _w(e / "storage/default.xml", TEMPLATE_POOL, 0o600)
    _w(e / "nwfilter/clean-traffic.xml", TEMPLATE_NWFILTER, 0o600)
    _w(e / "secrets/6f1c2b9e-1a2b-4c3d-8e9f-0a1b2c3d4e5f.xml", TEMPLATE_SECRET, 0o600)
    _w(base / "var/lib/libvirt/images/hardened-guest.qcow2", "QFI\xfb demo\n", 0o600)
    (base / "var/lib/libvirt/images").chmod(0o711)
    _w(base / "etc/selinux/config", "SELINUX=enforcing\nSELINUXTYPE=targeted\n")

def _capture(fn: Any) -> str:
    buf = io.StringIO()
    old = sys.stdout
    sys.stdout = buf
    try:
        fn()
    finally:
        sys.stdout = old
    return buf.getvalue()

def run_demo(verbose: bool = True) -> int:
    """Build weak + hardened fixture trees, audit both, verify, clean up."""
    print_header("OLibvirtX self-test (--demo)")
    tmp = Path(tempfile.mkdtemp(prefix="olibvirtx-demo-"))
    rc = 0
    saved_perms = CONFIG.get("check_perms", True)
    CONFIG["check_perms"] = True
    try:
        weak, hard = tmp / "weak", tmp / "hardened"
        build_weak_tree(weak)
        build_hardened_tree(hard)
        info(f"Fixtures in {tmp}")
        rep_w = spinner_run(lambda: run_audit(root=str(weak)), "auditing weak tree")
        rep_h = spinner_run(lambda: run_audit(root=str(hard)), "auditing hardened tree")
        got = {f["rule"] for f in rep_w["findings"]}
        # nwfilter catch-all accept is exercised separately (DOM-023 needs an empty nwfilter dir)
        nwf = audit_nwfilter("demo-nwfilter.xml", safe_xml(_WEAK_NWFILTER), {})
        if nwf:
            got.add("NET-003")
        expected = list(_EXPECTED_WEAK) + ["NET-003"]
        missed = [r for r in expected if r not in got]
        section("Weak tree")
        info(f"{len(rep_w['findings'])} findings, {len(got)} distinct rules, "
             f"score {rep_w['score']['score']} grade {rep_w['score']['grade']}")
        if missed:
            err(f"Missed {len(missed)} expected detection(s): {', '.join(missed)}")
            rc = 3
        else:
            ok(f"All {len(expected)} expected detections fired")
        if verbose:
            rows = [[sev_label(f["severity"]), f["rule"], shorten(f["evidence"], 60)]
                    for f in rep_w["findings"][:12]]
            table(["Severity", "Rule", "Evidence"], rows, max_col=62)
        section("Hardened tree")
        bad = filter_findings(rep_h["findings"], "medium")
        info(f"{len(rep_h['findings'])} findings, score {rep_h['score']['score']} grade {rep_h['score']['grade']}")
        for f in rep_h["findings"]:
            hint(f"{f['severity']:<6} {f['rule']} {shorten(f['evidence'], 70)}")
        if bad or rep_h["score"]["score"] < 90:
            err(f"Hardened tree not clean: {len(bad)} medium+ finding(s)")
            rc = 3
        else:
            ok("Hardened tree near-zero (no medium+ findings, score ≥ 90)")
        section("Secret-leak check")
        blobs = [export(rep_w, fmt) for fmt in EXPORTERS] + [export(rep_h, fmt) for fmt in EXPORTERS]
        blobs.append(_capture(lambda: render_report(rep_w)))
        blobs.append(list_rules_text())
        leaked = [s for s in _DEMO_SECRETS if any(s in b for b in blobs)]
        if leaked:
            err(f"{len(leaked)} secret value(s) leaked into output!")
            rc = 3
        else:
            ok(f"No secret values in TXT/MD/JSON/CSV/SARIF or terminal output ({len(_DEMO_SECRETS)} canaries)")
        try:
            json.loads(export(rep_w, "sarif"))
            json.loads(export(rep_w, "json"))
            ok("SARIF / JSON exports are valid JSON")
        except ValueError as e:
            err(f"Export JSON invalid: {e}"); rc = 3
        if gate(rep_w["findings"], "high") and not gate(rep_h["findings"], "medium"):
            ok("--fail-on gate behaves (weak fails, hardened passes)")
        else:
            err("--fail-on gate mismatch"); rc = 3
    finally:
        CONFIG["check_perms"] = saved_perms
        shutil.rmtree(tmp, ignore_errors=True)
        if not tmp.exists():
            info("Temporary fixtures removed")
    print()
    if rc == 0:
        ok(color("SELF-TEST PASSED", C.GREEN + C.BOLD))
    else:
        err("SELF-TEST FAILED")
    return rc
