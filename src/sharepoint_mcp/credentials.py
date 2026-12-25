"""Client credential of the MCP app registration for MSAL.

Supported: certificate (PEM with key and certificate, or PFX) and federated
credentials (workload identity token file). Client secrets are intentionally
not supported.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from .config import Settings

_CERT_BLOCK = re.compile(
    r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.DOTALL
)
_KEY_BLOCK = re.compile(
    r"-----BEGIN (?:ENCRYPTED |RSA )?PRIVATE KEY-----.+?-----END (?:ENCRYPTED |RSA )?PRIVATE KEY-----",
    re.DOTALL,
)


class CredentialError(ValueError):
    pass


def build_client_credential(settings: Settings, *, app_only: bool = False) -> dict[str, Any]:
    if app_only and settings.app_only_cert_path:
        return _certificate_credential(
            settings.app_only_cert_path, settings.app_only_cert_password(), "APP_ONLY_CERT_PATH"
        )
    if settings.cert_path:
        return _certificate_credential(settings.cert_path, settings.cert_password(), "CERT_PATH")
    token_file = settings.federated_token_file or os.getenv("AZURE_FEDERATED_TOKEN_FILE")
    if token_file:
        return _federated_credential(token_file)
    raise CredentialError(
        "No client credential configured: set CERT_PATH (certificate) or "
        "FEDERATED_TOKEN_FILE (federated credential). Client secrets are not supported."
    )


def _certificate_credential(cert_path: str, password: str | None, name: str) -> dict[str, Any]:
    path = Path(cert_path)
    if not path.is_file():
        raise CredentialError(f"{name} does not point to a readable file")
    credential: dict[str, Any]
    if path.suffix.lower() in {".pfx", ".p12"}:
        _check_pfx(path.read_bytes(), password, name)
        credential = {"private_key_pfx_path": str(path), "public_certificate": True}
    else:
        pem = path.read_text(encoding="utf-8")
        key = _KEY_BLOCK.search(pem)
        certs = _CERT_BLOCK.findall(pem)
        if not key or not certs:
            raise CredentialError(
                f"{name} must contain the private key and the certificate (PEM)"
            )
        _check_pem(key.group(0), certs[0], password, name)
        credential = {"private_key": key.group(0), "public_certificate": "\n".join(certs)}
    if password:
        credential["passphrase"] = password
    return credential


def _public_bytes(public_key: Any) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _check_pem(key_pem: str, cert_pem: str, password: str | None, name: str) -> None:
    """Load key and certificate now: a broken, encrypted-without-password or
    mismatching key must stop the start, not fail on the first user request."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    try:
        key = serialization.load_pem_private_key(
            key_pem.encode(), password.encode() if password else None
        )
        cert = x509.load_pem_x509_certificate(cert_pem.encode())
    except (ValueError, TypeError) as exc:
        raise CredentialError(f"{name}: private key or certificate unreadable ({type(exc).__name__})") from None
    if _public_bytes(key.public_key()) != _public_bytes(cert.public_key()):
        raise CredentialError(f"{name}: private key does not match the certificate")


def _check_pfx(data: bytes, password: str | None, name: str) -> None:
    from cryptography.hazmat.primitives.serialization import pkcs12

    try:
        key, cert, _extra = pkcs12.load_key_and_certificates(
            data, password.encode() if password else None
        )
    except (ValueError, TypeError) as exc:
        raise CredentialError(f"{name}: PFX unreadable ({type(exc).__name__})") from None
    if key is None or cert is None:
        raise CredentialError(f"{name}: PFX must contain the private key and the certificate")
    if _public_bytes(key.public_key()) != _public_bytes(cert.public_key()):
        raise CredentialError(f"{name}: private key does not match the certificate")


def _federated_credential(token_file: str) -> dict[str, Any]:
    path = Path(token_file)

    def assertion() -> str:
        # Re-read on every use: the platform rotates the projected token file.
        return path.read_text(encoding="utf-8").strip()

    if not path.is_file():
        raise CredentialError("federated token file is not readable")
    return {"client_assertion": assertion}
