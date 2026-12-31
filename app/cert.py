# SPDX-License-Identifier: AGPL-3.0-only
"""Erstellt eine interne CA und das Serverzertifikat, oder übernimmt ein eigenes Zertifikat."""
import datetime as dt
import os
import shutil
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def write(path: Path, data: bytes, mode: int) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.unlink(missing_ok=True)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    tmp.replace(path)


def pem_key(key) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def usage(ca: bool) -> x509.KeyUsage:
    return x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                         data_encipherment=False, key_agreement=False, key_cert_sign=ca,
                         crl_sign=ca, encipher_only=False, decipher_only=False)


def main(host: str, ca_dir: Path, tls_dir: Path, custom: Path) -> None:
    now = dt.datetime.now(dt.timezone.utc)
    own = custom / "fullchain.pem", custom / "privkey.pem"
    if all(p.is_file() for p in own):
        write(tls_dir / "server.crt", own[0].read_bytes(), 0o644)
        write(tls_dir / "server.key", own[1].read_bytes(), 0o600)
        print("Eigenes Zertifikat übernommen")
        return
    ca_key_file, ca_file = ca_dir / "ca.key", ca_dir / "ca.crt"
    if not ca_key_file.is_file():
        key = ec.generate_private_key(ec.SECP256R1())
        cert = (x509.CertificateBuilder().subject_name(name(f"Control Panel CA {host}"[:64]))
                .issuer_name(name(f"Control Panel CA {host}"[:64])).public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - dt.timedelta(hours=1))
                .not_valid_after(now + dt.timedelta(days=3650))
                .add_extension(x509.BasicConstraints(True, 0), True)
                .add_extension(usage(True), True)
                # Diese CA kann nur für genau diesen Namen Zertifikate ausstellen.
                .add_extension(x509.NameConstraints([x509.DNSName(host)], None), True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
                .sign(key, hashes.SHA256()))
        write(ca_key_file, pem_key(key), 0o600)
        write(ca_file, cert.public_bytes(serialization.Encoding.PEM), 0o644)
    ca = x509.load_pem_x509_certificate(ca_file.read_bytes())
    ca_key = serialization.load_pem_private_key(ca_key_file.read_bytes(), None)
    if x509.DNSName(host) not in ca.extensions.get_extension_for_class(
            x509.NameConstraints).value.permitted_subtrees:
        raise SystemExit("API_HOST wurde geändert: Volume 'ca' löschen und CA neu verteilen")
    crt = tls_dir / "server.crt"
    if crt.is_file():
        old = x509.load_pem_x509_certificate(crt.read_bytes())
        if old.issuer == ca.subject and old.not_valid_after_utc - now > dt.timedelta(days=60):
            print("Zertifikat gültig bis", old.not_valid_after_utc.date())
            return
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder().subject_name(name(host[:64])).issuer_name(ca.subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(hours=1))
            .not_valid_after(now + dt.timedelta(days=397))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), False)
            .add_extension(x509.BasicConstraints(False, None), True)
            .add_extension(usage(False), True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                           False)
            .sign(ca_key, hashes.SHA256()))
    write(tls_dir / "server.key", pem_key(key), 0o600)
    write(crt, cert.public_bytes(serialization.Encoding.PEM), 0o644)
    print("Neues Zertifikat gültig bis", cert.not_valid_after_utc.date())


if __name__ == "__main__":
    main(os.environ["API_HOST"], Path(os.environ.get("CA_DIR", "/ca")),
         Path(os.environ.get("TLS_DIR", "/tls")), Path(os.environ.get("CUSTOM_DIR", "/custom")))
