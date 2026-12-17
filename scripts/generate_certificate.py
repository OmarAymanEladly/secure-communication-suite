"""
Create a self-signed TLS certificate for local use.

Usage:
    python scripts/generate_certificate.py [extra host name or IP ...]

Writes certs/cert.pem and certs/key.pem. Both are ignored by git: each
computer should have its own private key.
"""

import ipaddress
import os
import sys

from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


CERTIFICATE_DIRECTORY = Path(__file__).resolve().parent.parent / "certs"
DEFAULT_HOSTS = ("localhost", "127.0.0.1")
VALID_DAYS = 365


def _alternative_name(host: str) -> x509.GeneralName:
    try:
        return x509.IPAddress(ipaddress.ip_address(host))
    except ValueError:
        return x509.DNSName(host)


def generate_certificate(
    directory: Path = CERTIFICATE_DIRECTORY,
    extra_hosts: tuple = ()
) -> tuple[Path, Path]:
    """Create a certificate and key, returning both paths."""

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = key.public_key()

    name = x509.Name([
        x509.NameAttribute(
            NameOID.COMMON_NAME,
            "Secure Communication Suite (local)"
        )
    ])

    now = datetime.now(timezone.utc)

    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=VALID_DAYS))
        .add_extension(
            x509.SubjectAlternativeName([
                _alternative_name(host)
                for host in (*DEFAULT_HOSTS, *extra_hosts)
            ]),
            critical=False
        )
        .add_extension(
            x509.BasicConstraints(ca=False, path_length=None),
            critical=True
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(public_key),
            critical=False
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(public_key),
            critical=False
        )
        .sign(key, hashes.SHA256())
    )

    directory.mkdir(parents=True, exist_ok=True)

    certificate_path = directory / "cert.pem"
    key_path = directory / "key.pem"

    certificate_path.write_bytes(
        certificate.public_bytes(serialization.Encoding.PEM)
    )

    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()
        )
    )
    os.chmod(key_path, 0o600)

    return certificate_path, key_path


if __name__ == "__main__":
    paths = generate_certificate(extra_hosts=tuple(sys.argv[1:]))

    for path in paths:
        print(f"Created {path}")
