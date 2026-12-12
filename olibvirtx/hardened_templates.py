from __future__ import annotations

from typing import Dict, Tuple

# ═══════════════════════════════════════════════════════════════
# HARDENED TEMPLATES
# ═══════════════════════════════════════════════════════════════


TEMPLATE_LIBVIRTD = """# /etc/libvirt/libvirtd.conf — OLibvirtX hardened baseline
listen_tls = 1
listen_tcp = 0
listen_addr = "10.0.0.10"
auth_tls = "sasl"
auth_unix_ro = "polkit"
auth_unix_rw = "polkit"
unix_sock_group = "libvirt"
unix_sock_ro_perms = "0777"
unix_sock_rw_perms = "0770"
unix_sock_admin_perms = "0700"
mdns_adv = 0
tls_no_verify_certificate = 0
tls_no_sanity_certificate = 0
tls_allowed_dn_list = [ "C=KW,O=OWL,CN=virt-admin" ]
sasl_allowed_username_list = [ "virtadmin@OWL.LOCAL" ]
access_drivers = [ "polkit" ]
max_anonymous_clients = 20
audit_level = 2
audit_logging = 1
log_level = 3
"""

TEMPLATE_QEMU = """# /etc/libvirt/qemu.conf — OLibvirtX hardened baseline
user = "qemu"
group = "qemu"
dynamic_ownership = 1
remember_owner = 1
clear_emulator_capabilities = 1
security_driver = [ "selinux" ]
security_default_confined = 1
security_require_confined = 1
namespaces = [ "mount" ]
seccomp_sandbox = 1
relaxed_acs_check = 0
vnc_listen = "127.0.0.1"
vnc_tls = 1
vnc_tls_x509_verify = 1
vnc_sasl = 1
spice_listen = "127.0.0.1"
spice_tls = 1
spice_sasl = 1
nbd_tls = 1
chardev_tls = 1
default_tls_x509_verify = 1
save_image_format = "zstd"
dump_image_format = "zstd"
"""

TEMPLATE_DOMAIN = """<domain type='kvm'>
  <name>hardened-guest</name>
  <memory unit='GiB'>4</memory>
  <vcpu>2</vcpu>
  <os><type arch='x86_64' machine='q35'>hvm</type><loader readonly='yes' secure='yes' type='pflash'>/usr/share/OVMF/OVMF_CODE.secboot.fd</loader></os>
  <features><acpi/><apic/><smm state='on'/></features>
  <on_crash>destroy</on_crash>
  <devices>
    <emulator>/usr/bin/qemu-system-x86_64</emulator>
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2' cache='none' io='native'/>
      <source file='/var/lib/libvirt/images/hardened-guest.qcow2'>
        <encryption format='luks'><secret type='passphrase' uuid='6f1c2b9e-1a2b-4c3d-8e9f-0a1b2c3d4e5f'/></encryption>
      </source>
      <target dev='vda' bus='virtio'/>
    </disk>
    <interface type='network'>
      <source network='default'/>
      <model type='virtio'/>
      <filterref filter='clean-traffic'/>
    </interface>
    <serial type='pty'><target port='0'/></serial>
    <console type='pty'><target type='serial' port='0'/></console>
    <graphics type='vnc' autoport='yes'><listen type='address' address='127.0.0.1'/></graphics>
    <rng model='virtio'><backend model='random'>/dev/urandom</backend></rng>
    <memballoon model='virtio'/>
  </devices>
  <seclabel type='dynamic' model='selinux' relabel='yes'/>
</domain>
"""

TEMPLATE_SECRET = """<secret ephemeral='no' private='yes'>
  <uuid>6f1c2b9e-1a2b-4c3d-8e9f-0a1b2c3d4e5f</uuid>
  <description>LUKS passphrase for hardened-guest vda</description>
  <usage type='volume'><volume>/var/lib/libvirt/images/hardened-guest.qcow2</volume></usage>
</secret>
"""

TEMPLATE_POOL = """<pool type='dir'>
  <name>default</name>
  <target>
    <path>/var/lib/libvirt/images</path>
    <permissions><mode>0711</mode><owner>0</owner><group>0</group></permissions>
  </target>
</pool>
"""

TEMPLATE_NWFILTER = """<filter name='clean-traffic' chain='root'>
  <filterref filter='no-mac-spoofing'/>
  <filterref filter='no-ip-spoofing'/>
  <filterref filter='allow-incoming-ipv4'/>
  <filterref filter='no-arp-spoofing'/>
  <filterref filter='no-other-l2-traffic'/>
  <filterref filter='qemu-announce-self'/>
</filter>
"""

TEMPLATE_NETWORK = """<network>
  <name>default</name>
  <forward mode='nat'/>
  <bridge name='virbr0' stp='on' delay='0'/>
  <ip address='192.168.122.1' netmask='255.255.255.0'>
    <dhcp><range start='192.168.122.2' end='192.168.122.254'/></dhcp>
  </ip>
</network>
"""

TEMPLATE_AA = """# /etc/apparmor.d/libvirt/TEMPLATE.qemu — OLibvirtX baseline
#include <tunables/global>
profile LIBVIRT_TEMPLATE flags=(attach_disconnected) {
  #include <abstractions/libvirt-qemu>
}
"""

TEMPLATES: Dict[str, Tuple[str, str]] = {
    "libvirtd": ("libvirtd.conf", TEMPLATE_LIBVIRTD),
    "qemu":     ("qemu.conf", TEMPLATE_QEMU),
    "domain":   ("hardened-guest.xml", TEMPLATE_DOMAIN),
    "secret":   ("secret.xml", TEMPLATE_SECRET),
    "pool":     ("pool-default.xml", TEMPLATE_POOL),
    "nwfilter": ("clean-traffic.xml", TEMPLATE_NWFILTER),
    "network":  ("network-default.xml", TEMPLATE_NETWORK),
    "apparmor": ("TEMPLATE.qemu", TEMPLATE_AA),
}
