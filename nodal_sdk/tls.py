"""Component identity: a private key, and a certificate issued by the ghost's CA.

The component generates its own key and a CSR, and sends the CSR to the ghost
with an HMAC keyed by its component token (the token itself is never sent). It
gets back a certificate signed by the ghost CA. The ghost locks the token to the
first key that enrolls with it, so the key is kept and reused on renewal.
Brain trusts that CA, so it will accept the component's cert; the component
trusts the same CA to authenticate brain. It comes with the certificate, and the
reply's HMAC proves it's from a ghost that knows our token. With a `ca_path` only
that CA is trusted, whatever the ghost sends.

Files live under ./certs/<name>/. Every start enrolls again with the same key,
which renews the certificate and tells the ghost where brain finds us now. The
stored certificate is only used while the ghost can't be reached.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import os
from dataclasses import dataclass
from typing import Tuple

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

# Where brain reaches us. None is for a component that connects to brain.
Address = Tuple[str, int]


class Refused(RuntimeError):
    """The ghost was reached, and won't enroll us. The stored certificate is no way around it."""


@dataclass
class Identity:
    key_pem: bytes
    cert_pem: bytes
    ca_pem: bytes


def _paths(name: str, cert_dir: str):
    d = os.path.join(cert_dir, name)
    return d, os.path.join(d, "component.key"), os.path.join(d, "component.crt"), os.path.join(d, "ca.crt")


def _load_ca(ca_path: str) -> bytes:
    if not os.path.isfile(ca_path):
        raise FileNotFoundError(f"CA certificate {ca_path!r} not found")
    with open(ca_path, "rb") as f:
        return f.read()


def _usable(cert_pem: bytes, ca_pem: bytes) -> str | None:
    """Return why a stored cert can't be reused, or None if it can."""
    try:
        cert = x509.load_pem_x509_certificate(cert_pem)
        ca = x509.load_pem_x509_certificate(ca_pem)
        cert.verify_directly_issued_by(ca)
    except Exception as e:
        return f"not issued by the configured CA ({e})"
    if cert.not_valid_after_utc < dt.datetime.now(dt.timezone.utc):
        return f"expired {cert.not_valid_after_utc:%Y-%m-%d %H:%M} UTC"
    return None


def _make_csr(key: ec.EllipticCurvePrivateKey, name: str) -> bytes:
    # The ghost only takes the key from it, and decides the names itself.
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    csr = x509.CertificateSigningRequestBuilder().subject_name(subject).sign(key, hashes.SHA256())
    return csr.public_bytes(serialization.Encoding.PEM)


def _hmac(token: str, parts: list) -> str:
    """Hex HMAC-SHA256 keyed by the token, of the parts joined by newlines."""
    msg = "\n".join("" if p is None else str(p) for p in parts)
    return hmac.new(token.encode("utf-8"), msg.encode("utf-8"), hashlib.sha256).hexdigest()


def _enroll(url: str, token: str, *, name: str, role: str, address: Address | None, csr: str):
    """Send the CSR to the ghost; return (certificate PEM, CA PEM)."""
    ip, port = address or (None, None)
    body = {
        "name": name,
        "component_type": role,
        "csr": csr,
        "mac": _hmac(token, [name, role, ip, port, csr]),
    }
    if address is not None:
        body.update(ip=ip, port=port)
    resp = requests.post(url, json=body, timeout=30)
    if resp.status_code == 400:
        raise Refused(
            f"Handshake with ghost at {url} refused (400): {resp.text[:200]}"
            + ("" if address else " (an older ghost needs every component's ip and port: update it)")
        )
    if resp.status_code == 401:
        raise Refused(
            f"Handshake with ghost at {url} refused (401): no token for '{name}', or the token doesn't match"
        )
    if resp.status_code == 409:
        raise Refused(
            f"Handshake with ghost at {url} refused (409): '{name}' is enrolled with another key or as another "
            f"component type; remove it in the ghost (or restore its old key) to enroll again"
        )
    if resp.status_code != 200:
        raise RuntimeError(f"Handshake with ghost at {url} failed: HTTP {resp.status_code} {resp.text[:200]}")
    try:
        data = resp.json()
        cert, ca, their_mac = data["certificate"], data["ca"], data["mac"]
    except (ValueError, KeyError, TypeError) as e:
        raise RuntimeError(f"Handshake with ghost at {url} returned an unexpected response ({e})")
    if not hmac.compare_digest(_hmac(token, [cert, ca]), str(their_mac).lower()):
        raise RuntimeError(f"Handshake with ghost at {url}: response failed its HMAC check; not trusting it")
    return cert.encode("utf-8"), ca.encode("utf-8")


def _saved(key_pem: bytes, cert_path: str, ca_path: str) -> Identity | None:
    """What an earlier handshake gave us, if it still works."""
    if not os.path.isfile(cert_path) or not os.path.isfile(ca_path):
        return None
    with open(cert_path, "rb") as f:
        cert_pem = f.read()
    ca_pem = _load_ca(ca_path)
    why = _usable(cert_pem, ca_pem)
    if why is not None:
        print(f"Stored certificate can't be used: {why}")
        return None
    return Identity(key_pem, cert_pem, ca_pem)


def load_or_enroll(
    *,
    name: str,
    component_type: str,
    address: Address | None,
    token: str,
    handshake_url: str,
    ca_path: str | None = None,
    cert_dir: str = "certs",
) -> Identity:
    d, key_path, cert_path, saved_ca_path = _paths(name, cert_dir)
    pinned = _load_ca(ca_path) if ca_path else None
    role = component_type.lower()

    key = None
    if os.path.isfile(key_path):
        with open(key_path, "rb") as f:
            key_pem = f.read()
        try:
            key = serialization.load_pem_private_key(key_pem, password=None)
        except ValueError as e:
            raise RuntimeError(f"Can't read the key in {key_path} ({e})")

    if key is None:
        # The ghost locks the token to the first key that enrolls with it, so
        # this key is saved before asking and reused on every later renewal.
        key = ec.generate_private_key(ec.SECP256R1())
        key_pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        os.makedirs(d, mode=0o700, exist_ok=True)
        fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key_pem)

    try:
        cert_pem, issuer_pem = _enroll(
            handshake_url,
            token,
            name=name,
            role=role,
            address=address,
            csr=_make_csr(key, name).decode("utf-8"),
        )
    except Refused:
        raise
    except (requests.RequestException, RuntimeError) as e:
        saved = _saved(key_pem, cert_path, ca_path or saved_ca_path)
        if saved is None:
            raise
        print(f"Using the certificate from an earlier handshake, couldn't enroll with ghost now: {e}")
        return saved

    ca_pem = pinned or issuer_pem
    why = _usable(cert_pem, ca_pem)
    if why is not None:
        same = issuer_pem.strip() == ca_pem.strip()
        raise RuntimeError(
            f"Ghost issued a certificate this component can't use: {why}"
            + ("" if same else f"; the ghost's CA differs from {ca_path}, is it the right ca.crt?")
        )

    for path, pem in ((saved_ca_path, issuer_pem), (cert_path, cert_pem)):
        with open(path, "wb") as f:
            f.write(pem)

    print(f"Handshake with ghost at {handshake_url} completed; certificate saved to {cert_path}")
    return Identity(key_pem, cert_pem, ca_pem)
