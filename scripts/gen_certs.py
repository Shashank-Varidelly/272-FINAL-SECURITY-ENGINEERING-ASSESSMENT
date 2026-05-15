#!/usr/bin/env python3
"""
Generate self-signed CA, server (receiver), and client (sender) certificates
for mutual TLS authentication. Run once before using Approach A.
"""

import datetime
import os
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

CERTS_DIR = Path(__file__).parent.parent / "certs"
CERTS_DIR.mkdir(exist_ok=True)

ONE_DAY = datetime.timedelta(days=1)
ONE_YEAR = datetime.timedelta(days=365)


def make_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def save_key(key, path: Path) -> None:
    with open(path, "wb") as f:
        f.write(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
    os.chmod(path, 0o600)
    print(f"  Wrote {path}")


def save_cert(cert, path: Path) -> None:
    with open(path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    print(f"  Wrote {path}")


def build_name(cn: str) -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SecureTransfer"),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )


def make_ca():
    print("Generating CA key and certificate...")
    ca_key = make_key()
    ca_name = build_name("SecureTransfer-CA")
    now = datetime.datetime.utcnow()

    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + ONE_YEAR)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    save_key(ca_key, CERTS_DIR / "ca.key")
    save_cert(ca_cert, CERTS_DIR / "ca.crt")
    return ca_key, ca_cert


def make_end_entity(cn: str, filename: str, ca_key, ca_cert, is_server: bool = True):
    print(f"Generating {cn} key and certificate...")
    key = make_key()
    name = build_name(cn)
    now = datetime.datetime.utcnow()

    usage = (
        x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=True,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=False,
            decipher_only=False,
        )
        if is_server
        else x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=True,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=False,
            decipher_only=False,
        )
    )

    ext_usage = (
        x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.SERVER_AUTH])
        if is_server
        else x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.CLIENT_AUTH])
    )

    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + ONE_YEAR)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(usage, critical=True)
        .add_extension(ext_usage, critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
    )

    if is_server:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(
                [x509.IPAddress(__import__("ipaddress").ip_address("127.0.0.1")),
                 x509.DNSName("localhost")]
            ),
            critical=False,
        )

    cert = builder.sign(ca_key, hashes.SHA256())
    save_key(key, CERTS_DIR / f"{filename}.key")
    save_cert(cert, CERTS_DIR / f"{filename}.crt")
    return key, cert


def main():
    print("=== Generating PKI for SecureTransfer ===\n")
    ca_key, ca_cert = make_ca()
    make_end_entity("receiver", "receiver", ca_key, ca_cert, is_server=True)
    make_end_entity("sender", "sender", ca_key, ca_cert, is_server=False)
    print("\nDone! Certificates written to certs/")
    print("Files:")
    for f in sorted(CERTS_DIR.iterdir()):
        print(f"  {f.name}")


if __name__ == "__main__":
    main()
