<h1 align="center">🦉 OLibvirtX</h1>

<p align="center"><b>Offline KVM / QEMU / libvirt Hypervisor Configuration Auditor</b><br/>
libvirtd.conf · qemu.conf · Domain XML · sVirt · Pools · Secrets · nwfilter · AppArmor/SELinux</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OLibvirtX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only hypervisors and guests you own or are explicitly permitted to assess. OLibvirtX is offline and read-only. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OLibvirtX is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

OLibvirtX reads KVM / QEMU / libvirt configuration straight off disk and assesses
it against a hypervisor-hardening catalogue. It parses `libvirtd.conf`,
`qemu.conf`, domain / storage-pool / network / nwfilter / secret XML and the
AppArmor / SELinux virt profiles, following include chains. Each finding maps to
a CWE, a MITRE ATT&CK technique and a CIS-KVM control, is scored and rolled up
into an A–F grade, and can be exported as TXT / Markdown / JSON / CSV / SARIF
2.1.0. XML parsing is hardened (DOCTYPE / ENTITY refused) and secret values are
never decrypted — they are always masked. Strictly read-only.

---

## 💭 Why I built this

A hypervisor is a trust boundary, and most of the ways to break it are a line in
a config file: `listen_tcp` with `auth_tcp="none"`, `security_driver="none"`
turning off sVirt, a VNC console on `0.0.0.0` with no TLS, raw PCI passthrough
without a vIOMMU, a shareable disk between guests, or a cloud-init secret baked
into the domain cmdline. I wanted one offline pass that understands the daemon,
the emulator and the domain XML together, explains why each setting matters, and
produces a CI-gradeable report — without ever touching a running guest.

---

## ✨ Features

- **libvirtd.conf** — `listen_tcp`, `auth_*`, socket perms, TLS verification,
  mDNS advertisement, access drivers, audit / logging
- **qemu.conf** — emulator user/group, capability clearing, `security_driver`,
  namespaces, seccomp, NBD / VNC / SPICE TLS + listen + password (masked)
- **Domain XML** — sVirt seclabels, PCI/USB host passthrough vs vIOMMU, USB
  redirection, shareable disks & cache modes, image perms, VNC/SPICE exposure,
  bound serial consoles, macvtap, nwfilter filterref, RNG, memballoon,
  cloud-init secrets, `qemu:commandline` passthrough
- **Pools / networks / nwfilters / secrets** — XML checks; secrets never decrypted
- **AppArmor / SELinux** — virt profile reference checks
- **Hardened XML parsing** — DOCTYPE / ENTITY refused
- **Scoring** — CWE / MITRE ATT&CK / CIS-KVM mapping, severity, A–F grade
- **Discovery** — audit a filesystem root, individual files, or a local-host scan
- **Exports** — TXT / Markdown / JSON / CSV / **SARIF 2.1.0**, `--fail-on` CI gate
- **Hardened templates** (`--template`), rule catalogue (`--list-rules` / `--explain`)
- **Self-test** (`--demo`) — weak vs hardened fixture trees verify detection
- Interactive menu-driven TUI and a full non-interactive CLI

---

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: no Python needed
- From source: Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OLibvirtX` from the
[v1.0 release](https://github.com/owlsecx/OLibvirtX/releases/tag/v1.0):

```bash
chmod +x OLibvirtX
./OLibvirtX --help
```

**From source:**

```bash
git clone https://github.com/owlsecx/OLibvirtX.git
cd OLibvirtX
python3 -m olibvirtx --help        # run in place
pip install .                  # or install the `OLibvirtX` command
```

---

## 🚀 Usage

```bash
OLibvirtX                                         # interactive menu
OLibvirtX --libvirtd /etc/libvirt/libvirtd.conf   # audit the daemon config
OLibvirtX --qemu-conf /etc/libvirt/qemu.conf      # audit the emulator config
OLibvirtX --domain vm.xml                          # audit a domain definition
OLibvirtX --root ./rootfs --scan                   # extracted tree / local host
OLibvirtX --domain vm.xml --format sarif -o out.sarif --fail-on high   # CI gate
OLibvirtX --template domain                         # print a hardened template
OLibvirtX --explain KVM-001 | --list-rules | --demo | --version
```

`--help` lists every option.

---

## 🗂️ Project layout

A Python package (`olibvirtx/`):

```
LICENSE
README.md
pyproject.toml
.gitignore
OLibvirtX.desktop
olibvirtx/
olibvirtx/__init__.py
olibvirtx/__main__.py
olibvirtx/analyze_apparmor_selinux.py
olibvirtx/analyze_domain_xml.py
olibvirtx/analyze_libvirtd.py
olibvirtx/analyze_pools_secrets.py
olibvirtx/analyze_qemu.py
olibvirtx/audit_engine.py
olibvirtx/banner.py
olibvirtx/cli_non_interactive_mode.py
olibvirtx/colour_design_system.py
olibvirtx/config.py
olibvirtx/discovery.py
olibvirtx/entry_point.py
olibvirtx/export_chooser.py
olibvirtx/finding_model.py
olibvirtx/hardened_templates.py
olibvirtx/identity_constants.py
olibvirtx/interactive_modules.py
olibvirtx/libvirt_conf_parser.py
olibvirtx/render_terminal.py
olibvirtx/report_exporters.py
olibvirtx/rule_catalog.py
olibvirtx/rule_views.py
olibvirtx/safe_file_xml.py
olibvirtx/save_clipboard.py
olibvirtx/scoring.py
olibvirtx/secret_masking.py
olibvirtx/self_test.py
olibvirtx/ui_primitives.py
```

---

## 🔍 Transparency

OLibvirtX is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** It uses only the Python standard library.
Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OLibvirtX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OLibvirtX is part of the **OwlSec Toolkit**: 275+ original security and privacy tools,
shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0](LICENSE).
