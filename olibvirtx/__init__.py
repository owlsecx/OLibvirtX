# OLibvirtX — Offline KVM / QEMU / libvirt Hypervisor Configuration Auditor
# Reads libvirt virtualization configuration off disk — libvirtd.conf,
# qemu.conf, domain / pool / network / nwfilter / secret XML and the
# AppArmor / SELinux virt profiles — and flags insecure listeners and
# auth, socket permissions, missing TLS verification, weak sVirt
# labelling, host PCI/USB passthrough, shareable disks, exposed
# VNC/SPICE, cloud-init secrets and qemu:commandline passthrough,
# mapping each finding to CWE / MITRE ATT&CK / CIS-KVM with a score,
# an A–F grade and TXT / MD / JSON / CSV / SARIF 2.1.0 export. Secret
# values are never decrypted. Strictly read-only. Standard library only.

__version__ = "1.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
