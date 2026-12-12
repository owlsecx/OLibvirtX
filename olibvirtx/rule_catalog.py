from __future__ import annotations

from typing import Any, Dict, Optional

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE
# ═══════════════════════════════════════════════════════════════


RULES: Dict[str, Dict[str, str]] = {}

def _rule(rid: str, severity: str, area: str, title: str, cwe: str, mitre: str,
          cis: str, desc: str, fix: str) -> None:
    RULES[rid] = {
        "id": rid, "severity": severity, "area": area, "title": title,
        "cwe": cwe, "mitre": mitre, "cis": cis, "description": desc, "fix": fix,
    }

# ── libvirtd.conf ────────────────────────────────────────────
_rule("LVD-001", "critical", "libvirtd", "Plain-text TCP listener enabled (listen_tcp=1)",
      "CWE-319", "T1021", "CIS-KVM 2.1",
      "libvirtd accepts management connections over unencrypted TCP (default port 16509). "
      "Every API call, including domain XML with secrets and migration streams, crosses the wire in clear.",
      "Set listen_tcp = 0 and use listen_tls = 1 with x509 client certificates, or SSH transport (qemu+ssh://).")
_rule("LVD-002", "critical", "libvirtd", "TCP socket requires no authentication (auth_tcp=\"none\")",
      "CWE-306", "T1078", "CIS-KVM 2.2",
      "auth_tcp = \"none\" grants full hypervisor control (create, attach host devices, read disks) to anyone who can reach the port.",
      "Set auth_tcp = \"sasl\" with GSSAPI/SCRAM and sasl_allowed_username_list, or disable listen_tcp.")
_rule("LVD-003", "high", "libvirtd", "Read-write UNIX socket has no authentication (auth_unix_rw=\"none\")",
      "CWE-306", "T1068", "CIS-KVM 2.3",
      "Any local user able to open the rw socket gets root-equivalent control of the hypervisor.",
      "Use auth_unix_rw = \"polkit\" and restrict unix_sock_group / unix_sock_rw_perms = \"0770\".")
_rule("LVD-004", "high", "libvirtd", "Read-write UNIX socket is world accessible (unix_sock_rw_perms)",
      "CWE-732", "T1068", "CIS-KVM 2.4",
      "A world-writable libvirt-sock lets every local account start privileged guests and mount host block devices.",
      "Set unix_sock_rw_perms = \"0770\" and unix_sock_group = \"libvirt\".")
_rule("LVD-005", "high", "libvirtd", "Admin UNIX socket is group/world accessible (unix_sock_admin_perms)",
      "CWE-732", "T1068", "CIS-KVM 2.4",
      "The admin socket controls daemon logging, client limits and can disconnect clients.",
      "Set unix_sock_admin_perms = \"0700\".")
_rule("LVD-006", "low", "libvirtd", "Custom tcp_port defined for plaintext listener",
      "CWE-1327", "T1046", "CIS-KVM 2.1",
      "A non-default tcp_port does not provide security; it is only meaningful while listen_tcp is enabled.",
      "Remove tcp_port and disable listen_tcp.")
_rule("LVD-007", "low", "libvirtd", "mDNS advertisement enabled (mdns_adv=1)",
      "CWE-200", "T1046", "CIS-KVM 2.5",
      "The daemon announces itself on the local network via Avahi, helping attackers enumerate hypervisors.",
      "Set mdns_adv = 0.")
_rule("LVD-008", "high", "libvirtd", "TLS client certificate verification disabled (tls_no_verify_certificate=1)",
      "CWE-295", "T1557", "CIS-KVM 2.6",
      "Any client presenting any certificate, or none, is accepted over TLS.",
      "Set tls_no_verify_certificate = 0 and populate tls_allowed_dn_list.")
_rule("LVD-009", "medium", "libvirtd", "TLS certificate sanity checks disabled (tls_no_sanity_certificate=1)",
      "CWE-295", "T1557", "CIS-KVM 2.6",
      "Expired or mis-purposed server certificates are tolerated.",
      "Set tls_no_sanity_certificate = 0.")
_rule("LVD-010", "medium", "libvirtd", "No fine-grained access control driver (access_drivers unset)",
      "CWE-285", "T1078", "CIS-KVM 2.7",
      "Without access_drivers = [ \"polkit\" ] every authenticated client has full API privileges.",
      "Set access_drivers = [ \"polkit\" ] and write polkit rules per user / domain.")
_rule("LVD-011", "medium", "libvirtd", "TLS listener without client DN allow-list (tls_allowed_dn_list)",
      "CWE-295", "T1078", "CIS-KVM 2.6",
      "Any certificate signed by the CA is accepted as a management client.",
      "Set tls_allowed_dn_list = [ \"C=..,O=..,CN=admin\" ].")
_rule("LVD-012", "medium", "libvirtd", "Network listener bound to all interfaces (listen_addr)",
      "CWE-1327", "T1021", "CIS-KVM 2.1",
      "The management plane is reachable on every host interface including guest bridges.",
      "Bind listen_addr to a dedicated management address.")
_rule("LVD-013", "low", "libvirtd", "Audit subsystem disabled (audit_level=0 / audit_logging=0)",
      "CWE-778", "T1562.006", "CIS-KVM 6.1",
      "VM lifecycle and device-attach events are not sent to auditd.",
      "Set audit_level = 2 and audit_logging = 1.")
_rule("LVD-014", "low", "libvirtd", "Debug logging enabled (log_level=1) — may record secrets",
      "CWE-532", "T1552.001", "CIS-KVM 6.2",
      "Debug logs contain full XML, QMP traffic and occasionally passwords.",
      "Use log_level = 3 and log_filters scoped to warnings.")
_rule("LVD-015", "low", "libvirtd", "High max_anonymous_clients allows pre-auth resource exhaustion",
      "CWE-400", "T1499", "CIS-KVM 2.8",
      "Many unauthenticated connections can be held open simultaneously.",
      "Keep max_anonymous_clients at 20 or lower.")
_rule("LVD-016", "critical", "libvirtd", "TLS socket requires no authentication (auth_tls=\"none\") with no DN list",
      "CWE-306", "T1078", "CIS-KVM 2.2",
      "TLS without DN allow-list and auth_tls=none trusts every CA-issued certificate.",
      "Set auth_tls = \"sasl\" or populate tls_allowed_dn_list.")
_rule("LVD-017", "medium", "libvirtd", "SASL authentication without sasl_allowed_username_list",
      "CWE-285", "T1078", "CIS-KVM 2.2",
      "Any principal in the SASL realm may manage the hypervisor.",
      "Set sasl_allowed_username_list = [ \"admin@REALM\" ].")
_rule("LVD-018", "medium", "libvirtd", "Weak TLS priority string (tls_priority)",
      "CWE-327", "T1557", "CIS-KVM 2.6",
      "The GnuTLS priority string re-enables SSL3/TLS1.0/1.1 or weak ciphers.",
      "Remove tls_priority or use \"@LIBVIRT,SYSTEM\" with a hardened system crypto policy.")
_rule("LVD-019", "medium", "libvirtd", "Read-write socket group is a broad group",
      "CWE-732", "T1068", "CIS-KVM 2.4",
      "unix_sock_group is set to a group such as users/staff/wheel that most accounts belong to.",
      "Use a dedicated libvirt group with explicit membership.")

# ── qemu.conf ────────────────────────────────────────────────
_rule("QEM-001", "high", "qemu", "QEMU emulator runs as root (user=\"root\")",
      "CWE-250", "T1068", "CIS-KVM 3.1",
      "A guest-to-emulator escape directly yields root on the host.",
      "Set user = \"qemu\" (or libvirt-qemu) and dynamic_ownership = 1.")
_rule("QEM-002", "high", "qemu", "QEMU emulator group is root (group=\"root\")",
      "CWE-250", "T1068", "CIS-KVM 3.1",
      "A compromised emulator gains read/write on every root-group file.",
      "Set group = \"qemu\" / \"kvm\".")
_rule("QEM-003", "high", "qemu", "Emulator capabilities retained (clear_emulator_capabilities=0)",
      "CWE-250", "T1068", "CIS-KVM 3.2",
      "QEMU keeps the full capability set when started as root.",
      "Set clear_emulator_capabilities = 1.")
_rule("QEM-004", "critical", "qemu", "sVirt mandatory access control disabled (security_driver=\"none\")",
      "CWE-693", "T1562.001", "CIS-KVM 3.3",
      "Without SELinux/AppArmor confinement one compromised guest can read every other guest's disks.",
      "Set security_driver = [ \"selinux\" ] or [ \"apparmor\" ] and keep the MAC policy enforcing.")
_rule("QEM-005", "medium", "qemu", "Private /dev namespace disabled (namespaces=[])",
      "CWE-668", "T1611", "CIS-KVM 3.4",
      "QEMU sees the full host /dev tree instead of only the nodes it needs.",
      "Set namespaces = [ \"mount\" ].")
_rule("QEM-006", "medium", "qemu", "NBD (migration/storage) TLS disabled (nbd_tls=0)",
      "CWE-319", "T1040", "CIS-KVM 3.5",
      "Disk contents mirrored during storage migration traverse the network in clear.",
      "Set nbd_tls = 1 with nbd_tls_x509_cert_dir.")
_rule("QEM-007", "high", "qemu", "VNC console bound to all interfaces (vnc_listen)",
      "CWE-1327", "T1021.005", "CIS-KVM 3.6",
      "Every guest console is reachable from the network by default.",
      "Set vnc_listen = \"127.0.0.1\" and tunnel via SSH / websockify with auth.")
_rule("QEM-008", "high", "qemu", "Public VNC without a password (vnc_password empty)",
      "CWE-306", "T1021.005", "CIS-KVM 3.6",
      "Anyone reaching the port gets keyboard/video of guests (VM takeover, BIOS/grub access).",
      "Set vnc_tls = 1 with vnc_tls_x509_verify = 1, or vnc_sasl = 1; bind to localhost.")
_rule("QEM-009", "medium", "qemu", "Short / weak VNC password (vnc_password)",
      "CWE-521", "T1110", "CIS-KVM 3.6",
      "VNC authentication uses DES with at most 8 characters and is trivially brute-forced.",
      "Prefer vnc_sasl or TLS client certs; never rely on vnc_password alone.")
_rule("QEM-010", "medium", "qemu", "VNC TLS disabled on public listener (vnc_tls=0)",
      "CWE-319", "T1040", "CIS-KVM 3.6",
      "Console keystrokes (including guest passwords) are sent in clear.",
      "Set vnc_tls = 1 and vnc_tls_x509_verify = 1.")
_rule("QEM-011", "high", "qemu", "SPICE console bound to all interfaces (spice_listen)",
      "CWE-1327", "T1021", "CIS-KVM 3.7",
      "SPICE consoles (with USB redirection and clipboard) are network-reachable.",
      "Set spice_listen = \"127.0.0.1\".")
_rule("QEM-012", "medium", "qemu", "SPICE TLS disabled on public listener (spice_tls=0)",
      "CWE-319", "T1040", "CIS-KVM 3.7",
      "SPICE channels, including clipboard and USB, travel unencrypted.",
      "Set spice_tls = 1.")
_rule("QEM-013", "high", "qemu", "Public SPICE without password (spice_password empty)",
      "CWE-306", "T1021", "CIS-KVM 3.7",
      "Unauthenticated SPICE gives console and USB redirection into guests.",
      "Use spice_sasl = 1 or ticketed passwords set per domain; bind to localhost.")
_rule("QEM-014", "low", "qemu", "Managed-save images uncompressed (save_image_format=\"raw\")",
      "CWE-312", "T1003", "CIS-KVM 3.8",
      "Saved guest RAM (keys, passwords) is written verbatim to /var/lib/libvirt/qemu/save.",
      "Use a compressed format and encrypt the save directory; restrict permissions to 0700.")
_rule("QEM-015", "low", "qemu", "Core-dump images uncompressed (dump_image_format=\"raw\")",
      "CWE-312", "T1003", "CIS-KVM 3.8",
      "Crash dumps of guest memory are stored in clear.",
      "Use a compressed format and restrict the dump directory.")
_rule("QEM-016", "medium", "qemu", "Unconfined domains allowed by default (security_default_confined=0)",
      "CWE-693", "T1562.001", "CIS-KVM 3.3",
      "Domains without an explicit seclabel are started unconfined.",
      "Set security_default_confined = 1 and security_require_confined = 1.")
_rule("QEM-017", "low", "qemu", "Confinement not required (security_require_confined=0)",
      "CWE-693", "T1562.001", "CIS-KVM 3.3",
      "A domain XML can opt out of sVirt with <seclabel type='none'/>.",
      "Set security_require_confined = 1.")
_rule("QEM-018", "medium", "qemu", "cgroup_device_acl exposes sensitive host devices",
      "CWE-668", "T1611", "CIS-KVM 3.4",
      "Raw memory, disks or input devices are whitelisted for every emulator process.",
      "Keep cgroup_device_acl to the default null/full/zero/random/urandom/ptmx/kvm set.")
_rule("QEM-019", "medium", "qemu", "QEMU seccomp sandbox disabled (seccomp_sandbox=0)",
      "CWE-693", "T1611", "CIS-KVM 3.9",
      "The emulator may invoke obsolete/dangerous syscalls (spawn, setuid, resourcecontrol).",
      "Set seccomp_sandbox = 1.")
_rule("QEM-020", "low", "qemu", "Default TLS peer verification disabled (default_tls_x509_verify=0)",
      "CWE-295", "T1557", "CIS-KVM 3.5",
      "Migration / chardev / NBD TLS endpoints accept unverified peers.",
      "Set default_tls_x509_verify = 1.")
_rule("QEM-021", "medium", "qemu", "Relaxed PCI ACS check (relaxed_acs_check=1)",
      "CWE-1189", "T1611", "CIS-KVM 4.1",
      "Devices in non-isolated IOMMU groups may be passed through, enabling peer-to-peer DMA.",
      "Set relaxed_acs_check = 0 and only assign devices with proper ACS isolation.")
_rule("QEM-022", "medium", "qemu", "Chardev TLS disabled (chardev_tls=0) with network chardevs",
      "CWE-319", "T1040", "CIS-KVM 3.5",
      "TCP serial consoles are unencrypted.",
      "Set chardev_tls = 1.")
_rule("QEM-023", "low", "qemu", "Cleartext password stored in qemu.conf",
      "CWE-256", "T1552.001", "CIS-KVM 3.6",
      "Console passwords in a world-readable configuration file leak to every local user.",
      "Use SASL; if a password is unavoidable restrict qemu.conf to 0600 root:root.")

# ── domain XML ───────────────────────────────────────────────
_rule("DOM-001", "medium", "domain", "XML document contains DOCTYPE / ENTITY — refused",
      "CWE-776", "T1203", "CIS-KVM 1.2",
      "Entity expansion can be used for billion-laughs or external entity attacks against parsers.",
      "Libvirt never emits DTDs; regenerate the dump with virsh dumpxml.")
_rule("DOM-002", "high", "domain", "sVirt confinement disabled (seclabel type='none')",
      "CWE-693", "T1562.001", "CIS-KVM 3.3",
      "This guest's QEMU process runs without SELinux/AppArmor separation from other guests.",
      "Remove <seclabel type='none'/> or use type='dynamic'.")
_rule("DOM-003", "low", "domain", "No explicit seclabel — relies on host default",
      "CWE-693", "T1562.001", "CIS-KVM 3.3",
      "If qemu.conf has security_default_confined=0 the guest starts unconfined.",
      "Add <seclabel type='dynamic' model='selinux' relabel='yes'/> (or apparmor).")
_rule("DOM-004", "high", "domain", "PCI host device passthrough without vIOMMU",
      "CWE-1189", "T1564.006", "CIS-KVM 4.1",
      "A passed-through PCI device can DMA into guest memory; without <iommu> the guest cannot isolate it, "
      "and host IOMMU state cannot be verified offline.",
      "Enable intel_iommu=on/amd_iommu=on on the host, add <iommu model='intel'/> and <features><ioapic driver='qemu'/></features>.")
_rule("DOM-005", "medium", "domain", "USB host device passthrough",
      "CWE-284", "T1200", "CIS-KVM 4.2",
      "Host USB devices (tokens, HID, storage) are handed directly to the guest.",
      "Only pass through vetted devices by vendor/product id; prefer virtio alternatives.")
_rule("DOM-006", "medium", "domain", "USB redirection channel (redirdev) enabled",
      "CWE-284", "T1200", "CIS-KVM 4.2",
      "SPICE clients can push arbitrary USB devices into the guest (and to QEMU's usbredir parser).",
      "Remove <redirdev> or add a <redirfilter> allow-list.")
_rule("DOM-007", "medium", "domain", "Block device shared between guests (disk type='block' shareable)",
      "CWE-362", "T1565.001", "CIS-KVM 4.3",
      "Raw host block devices attached shareable can be modified concurrently by several guests.",
      "Use a cluster filesystem or remove <shareable/>; ensure sVirt shared label.")
_rule("DOM-008", "high", "domain", "Shareable disk with host page cache (cache='writeback'/'unsafe')",
      "CWE-662", "T1565.001", "CIS-KVM 4.3",
      "Host caching on a shared disk causes corruption and cross-guest data exposure.",
      "Use <driver cache='none' io='native'/> for shareable disks.")
_rule("DOM-009", "medium", "domain", "Disk image file is world readable / writable",
      "CWE-732", "T1005", "CIS-KVM 4.4",
      "Any local user may read (or modify) the guest's entire filesystem.",
      "chmod 0600 and chown qemu:qemu (or rely on dynamic_ownership).")
_rule("DOM-010", "low", "domain", "Disk image stored in a temporary / user-writable location",
      "CWE-377", "T1005", "CIS-KVM 4.4",
      "Images under /tmp, /var/tmp or /dev/shm can be swapped by other users.",
      "Store images in a dedicated storage pool such as /var/lib/libvirt/images.")
_rule("DOM-011", "low", "domain", "SPICE agent channel (spicevmc) — clipboard / file sharing",
      "CWE-200", "T1115", "CIS-KVM 4.5",
      "The vdagent channel shares clipboard and drag-and-drop between client and guest.",
      "Remove the spicevmc channel on sensitive guests or disable copy-paste in <graphics>.")
_rule("DOM-012", "critical", "domain", "Network-exposed graphics console without password",
      "CWE-306", "T1021.005", "CIS-KVM 3.6",
      "VNC/SPICE listens on all addresses and no passwd attribute is set.",
      "Bind listen='127.0.0.1' and set passwd/TLS/SASL.")
_rule("DOM-013", "medium", "domain", "Graphics console listens on all interfaces",
      "CWE-1327", "T1021.005", "CIS-KVM 3.6",
      "Even with a password the DES-based VNC auth is weak and network-exposed.",
      "Bind listen='127.0.0.1' or use a <listen type='socket'/>.")
_rule("DOM-014", "medium", "domain", "Console password stored in domain XML (masked)",
      "CWE-256", "T1552.001", "CIS-KVM 3.6",
      "Dumps made with --security-info include the cleartext passwd.",
      "Rotate the password; keep XML dumps 0600; prefer SASL/TLS.")
_rule("DOM-015", "high", "domain", "Serial/console chardev bound to network (mode='bind')",
      "CWE-306", "T1021", "CIS-KVM 4.6",
      "A TCP/telnet/UDP serial port on a non-loopback address gives an unauthenticated guest shell / boot console.",
      "Use type='pty' or a UNIX socket; if TCP is needed bind to 127.0.0.1 and enable chardev TLS.")
_rule("DOM-016", "medium", "domain", "macvtap interface (type='direct') bypasses host bridge filtering",
      "CWE-284", "T1599", "CIS-KVM 5.1",
      "macvtap traffic does not traverse host netfilter/ebtables; mode='passthrough' gives the guest the physical NIC.",
      "Use a libvirt bridge/network with nwfilter, or VEPA with switch-side policy.")
_rule("DOM-017", "low", "domain", "Interface without nwfilter (no filterref)",
      "CWE-284", "T1557.002", "CIS-KVM 5.2",
      "The guest may spoof MAC/IP/ARP and attack neighbours on the bridge.",
      "Add <filterref filter='clean-traffic'/> to each interface.")
_rule("DOM-018", "low", "domain", "RNG device backend is not /dev/urandom",
      "CWE-330", "T1499", "CIS-KVM 4.7",
      "/dev/random may block (DoS) and egd backends pull entropy over the network.",
      "Use <rng model='virtio'><backend model='random'>/dev/urandom</backend></rng>.")
_rule("DOM-019", "low", "domain", "Memory balloon disabled (memballoon model='none')",
      "CWE-400", "T1499", "CIS-KVM 4.8",
      "The host cannot reclaim guest memory under pressure; overcommitted hosts risk OOM kills.",
      "Use <memballoon model='virtio'/> with autodeflate, or size hosts without overcommit.")
_rule("DOM-020", "critical", "domain", "Secrets in kernel cmdline / sysinfo / cloud-init (masked)",
      "CWE-798", "T1552.001", "CIS-KVM 4.9",
      "Passwords, tokens or cloud-init user-data are embedded in domain XML and visible via virsh dumpxml and /proc.",
      "Deliver cloud-init via an encrypted config drive or metadata service; never embed credentials in <cmdline>/<sysinfo>.")
_rule("DOM-021", "high", "domain", "qemu:commandline passthrough in use",
      "CWE-693", "T1564.006", "CIS-KVM 4.10",
      "Raw QEMU arguments bypass libvirt validation, sVirt labelling and cgroup device ACLs.",
      "Express the configuration with native libvirt XML elements.")
_rule("DOM-022", "critical", "domain", "Dangerous raw QEMU argument in qemu:commandline",
      "CWE-250", "T1564.006", "CIS-KVM 4.10",
      "Arguments such as -monitor tcp, -gdb, -sandbox off, hostfwd, vfio-pci or -runas expose the emulator or host.",
      "Remove the argument; use native XML with sVirt-labelled resources.")
_rule("DOM-023", "medium", "domain", "No nwfilter definitions found for this hypervisor",
      "CWE-284", "T1557.002", "CIS-KVM 5.2",
      "Interfaces cannot be protected against spoofing because no nwfilter exists in the audited tree.",
      "Install the default libvirt nwfilters (clean-traffic) and reference them from interfaces.")
_rule("DOM-024", "high", "domain", "Host filesystem passthrough of sensitive path (virtiofs/9p)",
      "CWE-552", "T1611", "CIS-KVM 4.11",
      "<filesystem> exports /, /etc, /root, /home or /var with accessmode passthrough/mapped.",
      "Share only a dedicated directory, readonly where possible, with accessmode='squash'.")
_rule("DOM-025", "info", "domain", "Hypervisor hidden from guest (kvm hidden state='on')",
      "CWE-693", "T1497.001", "CIS-KVM 4.12",
      "Hiding the KVM signature is a classic anti-analysis / sandbox-evasion setting.",
      "Remove <kvm><hidden state='on'/></kvm> unless required for vendor driver quirks.")
_rule("DOM-026", "medium", "domain", "Network disk without authentication/TLS (nbd/iscsi/rbd)",
      "CWE-319", "T1040", "CIS-KVM 4.13",
      "Guest disk blocks are read over the network with no <auth> and no tls='yes'.",
      "Add <auth> with a libvirt secret and tls='yes' where supported.")
_rule("DOM-027", "medium", "domain", "Non-standard emulator binary path",
      "CWE-427", "T1574", "CIS-KVM 4.14",
      "<emulator> points outside /usr — a writable wrapper script can be swapped for a backdoor.",
      "Use the distribution QEMU binary under /usr/bin or /usr/libexec.")
_rule("DOM-028", "low", "domain", "Crash action dumps guest memory (on_crash coredump-*)",
      "CWE-528", "T1003", "CIS-KVM 3.8",
      "Guest RAM, including secrets, is written to disk on crash.",
      "Use on_crash='restart' or 'destroy', or secure the dump directory.")
_rule("DOM-029", "medium", "domain", "Interface type='ethernet' with host script",
      "CWE-78", "T1059.004", "CIS-KVM 5.3",
      "An arbitrary host script runs as root when the guest NIC is created.",
      "Use bridge/network interfaces; remove <script path=.../>.")
_rule("DOM-030", "low", "domain", "Disk not encrypted (no <encryption> on file/block disk)",
      "CWE-311", "T1005", "CIS-KVM 4.15",
      "The guest disk is stored in clear on the host; theft of the image exposes data.",
      "Use qcow2/LUKS with <encryption format='luks'><secret type='passphrase' uuid=.../></encryption>.")
_rule("DOM-031", "medium", "domain", "sVirt relabelling disabled (seclabel relabel='no')",
      "CWE-693", "T1562.001", "CIS-KVM 3.3",
      "Resources are not labelled for this guest; access depends on generic labels shared with others.",
      "Use relabel='yes' with dynamic labels.")
_rule("DOM-032", "high", "domain", "Static seclabel shared with privileged context",
      "CWE-266", "T1562.001", "CIS-KVM 3.3",
      "A static label such as unconfined_t or svirt_t without categories removes MCS separation.",
      "Use type='dynamic' so each guest gets unique MCS categories.")

# ── MAC (AppArmor / SELinux) ─────────────────────────────────
_rule("MAC-001", "high", "mac", "AppArmor selected but libvirt profiles missing",
      "CWE-693", "T1562.001", "CIS-KVM 3.3",
      "security_driver references apparmor but no /etc/apparmor.d/libvirt templates or libvirt-qemu abstraction exist.",
      "Install the libvirt AppArmor profiles and keep them in enforce mode.")
_rule("MAC-002", "high", "mac", "Over-broad rule in libvirt AppArmor profile",
      "CWE-732", "T1611", "CIS-KVM 3.3",
      "A profile grants recursive /** write, raw capabilities or unconfined execution to QEMU.",
      "Remove wildcard write and capability sys_admin/sys_module rules.")
_rule("MAC-003", "high", "mac", "SELinux disabled or permissive on hypervisor",
      "CWE-693", "T1562.001", "CIS-KVM 3.3",
      "sVirt cannot enforce guest separation while SELinux is not enforcing.",
      "Set SELINUX=enforcing in /etc/selinux/config.")
_rule("MAC-004", "medium", "mac", "AppArmor libvirt profile in complain mode",
      "CWE-693", "T1562.001", "CIS-KVM 3.3",
      "A complain-mode profile only logs violations.",
      "Remove flags=(complain) and reload with aa-enforce.")

# ── storage pools ────────────────────────────────────────────
_rule("POOL-001", "medium", "pool", "Storage pool target permissions too broad (XML mode)",
      "CWE-732", "T1005", "CIS-KVM 4.4",
      "The pool <permissions><mode> grants world access to the image directory.",
      "Use <mode>0711</mode> (dir) and 0600 for volumes.")
_rule("POOL-002", "high", "pool", "Storage pool directory world-writable on disk",
      "CWE-732", "T1565.001", "CIS-KVM 4.4",
      "Local users can drop or replace guest images.",
      "chmod 0711 the pool directory, owned by root.")
_rule("POOL-003", "low", "pool", "Storage pool in temporary location",
      "CWE-377", "T1005", "CIS-KVM 4.4",
      "Pool path under /tmp, /var/tmp or /dev/shm.",
      "Relocate the pool under /var/lib/libvirt/images.")
_rule("POOL-004", "medium", "pool", "Network storage pool without authentication",
      "CWE-306", "T1040", "CIS-KVM 4.13",
      "iscsi/rbd/netfs pool has no <auth> element.",
      "Configure CHAP/cephx with a libvirt secret.")

# ── secrets ──────────────────────────────────────────────────
_rule("SEC-001", "medium", "secret", "Secret not private (private='no') — value retrievable via API",
      "CWE-522", "T1552", "CIS-KVM 4.16",
      "virsh secret-get-value returns the passphrase to any API client.",
      "Define secrets with private='yes'.")
_rule("SEC-002", "high", "secret", "Secret value file readable by non-root",
      "CWE-312", "T1552.001", "CIS-KVM 4.16",
      "Stored secret value (*.base64) is group/world readable.",
      "chmod 0600 /etc/libvirt/secrets/*; owner root.")
_rule("SEC-003", "medium", "secret", "Secret value file present for non-ephemeral secret",
      "CWE-312", "T1552.001", "CIS-KVM 4.16",
      "Volume encryption key material is persisted on disk (presence only, value never read).",
      "Use ephemeral='yes' secrets set at boot from a vault/TPM where possible.")
_rule("SEC-004", "low", "secret", "Disk references secret UUID not found in audited tree",
      "CWE-1059", "T1552", "CIS-KVM 4.16",
      "Encryption/auth secret referenced by a domain was not found — guest may fail to start or key is stored elsewhere.",
      "Ensure the secret is defined and documented.")

# ── networks / nwfilter ──────────────────────────────────────
_rule("NET-001", "medium", "network", "Virtual network forward mode='open' (no firewall rules)",
      "CWE-284", "T1599", "CIS-KVM 5.1",
      "libvirt adds no firewall rules; guests are routed without filtering.",
      "Use mode='nat' or 'route' with host firewall policy.")
_rule("NET-002", "low", "network", "Virtual network routes guests to host LAN (forward mode='route'/'bridge')",
      "CWE-1327", "T1599", "CIS-KVM 5.1",
      "Guests are directly reachable from / to the physical network.",
      "Prefer NAT for untrusted guests and add nwfilters.")
_rule("NET-003", "medium", "nwfilter", "nwfilter accepts all traffic",
      "CWE-284", "T1557.002", "CIS-KVM 5.2",
      "A filter contains an unconditional accept rule at high priority, neutralising anti-spoofing.",
      "Base filters on clean-traffic and remove catch-all accept rules.")

# ── filesystem ───────────────────────────────────────────────
_rule("FS-001", "medium", "fs", "libvirt configuration file world-readable / writable",
      "CWE-732", "T1552.001", "CIS-KVM 1.3",
      "A config file containing secrets or security settings is accessible to all users.",
      "chmod 0600 (secrets) / 0644 (no secrets) owned by root; never world-writable.")
_rule("FS-002", "info", "fs", "File could not be parsed",
      "CWE-20", "T1082", "CIS-KVM 1.2",
      "The file is not valid libvirt configuration or XML; it was skipped.",
      "Verify with virt-xml-validate or libvirtd --test.")

def finding(rid: str, file: str, evidence: str = "", detail: str = "",
            line: int = 0, severity: Optional[str] = None) -> Dict[str, Any]:
    r = RULES.get(rid, {})
    return {
        "rule": rid,
        "severity": severity or r.get("severity", "info"),
        "area": r.get("area", "?"),
        "title": r.get("title", rid),
        "cwe": r.get("cwe", ""), "mitre": r.get("mitre", ""), "cis": r.get("cis", ""),
        "file": file, "line": int(line or 0),
        "evidence": evidence, "detail": detail or r.get("description", ""),
        "fix": r.get("fix", ""),
    }
