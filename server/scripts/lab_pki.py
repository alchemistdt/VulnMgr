"""Lab PKI for testing agents in VMs: a long-lived lab CA plus a server certificate that covers
every IPv4 address of this PC, 10.0.2.2 (VirtualBox NAT's address for the host) and localhost.

The CA is created once and kept: agents downloaded in lab mode trust only this CA, so it must not
change. The server certificate is re-issued whenever this PC's addresses change.
Files live in server/data/lab-pki/ (git-ignored).
"""
from __future__ import annotations

import datetime
import ipaddress
import json
import pathlib
import socket

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

VBOX_NAT_HOST = "10.0.2.2"


def host_ipv4_addresses() -> list[str]:
    addrs = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            addrs.add(info[4][0])
    except OSError:
        pass
    primary = primary_ipv4()
    if primary:
        addrs.add(primary)
    return sorted(a for a in addrs if not a.startswith(("127.", "169.254.")))


def primary_ipv4() -> str:
    """Address of the interface that holds the default route (no packet is sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))  # TEST-NET-1: never routed anywhere real
        return s.getsockname()[0]
    except OSError:
        return ""
    finally:
        s.close()


def _pem(obj) -> bytes:
    return obj.public_bytes(serialization.Encoding.PEM)


def ensure(directory: pathlib.Path) -> dict:
    """Create or refresh the lab PKI. Returns paths and the names the certificate covers."""
    directory.mkdir(parents=True, exist_ok=True)
    ca_crt, ca_key = directory / "ca.crt", directory / "ca.key"
    srv_chain, srv_key, meta = directory / "server-fullchain.crt", directory / "server.key", directory / "san.json"
    now = datetime.datetime.now(datetime.timezone.utc)

    if not ca_crt.exists():
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "VulnMgr Lab CA")])
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(minutes=5))
                .not_valid_after(now + datetime.timedelta(days=3650))
                .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
                .sign(key, hashes.SHA256()))
        ca_key.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                             serialization.NoEncryption()))
        ca_crt.write_bytes(_pem(cert))

    ips = sorted(set(host_ipv4_addresses() + [VBOX_NAT_HOST, "127.0.0.1"]))
    names = {"ips": ips, "dns": ["localhost", socket.gethostname().lower()]}
    current = json.loads(meta.read_text()) if meta.exists() else None
    if current != names or not srv_chain.exists():
        ca = x509.load_pem_x509_certificate(ca_crt.read_bytes())
        ca_private = serialization.load_pem_private_key(ca_key.read_bytes(), password=None)
        key = ec.generate_private_key(ec.SECP256R1())
        san = [x509.IPAddress(ipaddress.ip_address(i)) for i in ips] + [x509.DNSName(d) for d in names["dns"]]
        cert = (x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "VulnMgr lab server")]))
                .issuer_name(ca.subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(minutes=5))
                .not_valid_after(now + datetime.timedelta(days=397))
                .add_extension(x509.SubjectAlternativeName(san), critical=False)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .sign(ca_private, hashes.SHA256()))
        srv_key.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()))
        # Leaf + CA, so clients that pin the CA can build the chain without trusting it system-wide.
        srv_chain.write_bytes(_pem(cert) + ca_crt.read_bytes())
        meta.write_text(json.dumps(names))
    return {"ca": ca_crt, "chain": srv_chain, "key": srv_key, **names}
