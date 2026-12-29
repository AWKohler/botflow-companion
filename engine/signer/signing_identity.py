"""The development certificate and private key Companion signs with.

A certificate is only useful together with the private key it was made for, so
both are kept, per Apple team and account, and used again for every install.
Requesting a new certificate each time fills the account's small allowance.

Certificates are revoked in two cases only:
  * it is certainly ours: made by this copy of Companion, or by any version of
    Companion on a free personal team (which has exactly one member);
  * the user picked it, after CertificateLimitError told them there is no room.
Apps signed with a revoked certificate can stop opening until reinstalled.
"""
import base64
import hashlib
import json
import os
import re
import tempfile
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

MACHINE_NAME = "Botflow Companion"
# What versions up to 1.1.0 called themselves. They threw their keys away, so
# nothing can sign with these certificates any more.
LEGACY_MACHINE_NAME = "IOSSandboxExplorer"

_lock = threading.RLock()


class CertificateLimitError(Exception):
    """Apple allows no further certificate, and none is ours to replace."""

    def __init__(self, team_id, certificates):
        self.team_id = team_id
        self.certificates = certificates
        super().__init__(
            "Your Apple account has no room for another development certificate. "
            "Open Botflow Companion's control panel (http://127.0.0.1:17321), choose "
            "a certificate to replace, then run the install again."
        )


def default_directory():
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home())
    else:
        base = Path.home() / "Library" / "Application Support"
    return base / "BotflowCompanion" / "signing"


def _der(raw):
    if not raw:
        return None
    if isinstance(raw, str):
        try:
            return base64.b64decode(raw)
        except ValueError:
            return None
    return bytes(raw)


def _load(raw):
    from cryptography import x509
    der = _der(raw)
    if not der:
        return None
    try:
        return x509.load_der_x509_certificate(der)
    except ValueError:
        return None


def _public_bytes(public_key):
    from cryptography.hazmat.primitives import serialization as s
    return public_key.public_bytes(s.Encoding.DER, s.PublicFormat.SubjectPublicKeyInfo)


def _serial(value):
    return str(value or "").replace(":", "").replace(" ", "").upper().lstrip("0")


def _entry_serial(entry):
    cert = _load(entry.get("certContent"))
    if cert is not None:
        return _serial(f"{cert.serial_number:X}")
    return _serial(entry.get("serialNumber") or entry.get("serialNum"))


def certificate_der_for_key(private_key, entries):
    """The DER certificate among Apple's entries that belongs to this key."""
    from cryptography.hazmat.primitives.serialization import Encoding
    wanted = _public_bytes(private_key.public_key())
    for entry in entries:
        cert = _load(entry.get("certContent"))
        if cert is not None and _public_bytes(cert.public_key()) == wanted:
            return cert.public_bytes(Encoding.DER)
    return None


def is_certificate_limit(error):
    if getattr(error, "code", None) == 7460:
        return True
    text = str(error).lower()
    return "certificate" in text and any(
        s in text for s in ("maximum", "already have a current", "pending certificate request"))


class SigningIdentityStore:
    def __init__(self, directory=None):
        self.directory = Path(directory) if directory else default_directory()

    # ── files ────────────────────────────────────────────────────────────────
    def _write(self, path, text):
        """Whole file or nothing, readable by this user only from the start."""
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, tmp = tempfile.mkstemp(dir=self.directory)  # created 0600
        try:
            with os.fdopen(fd, "w") as f:
                f.write(text)
            os.replace(tmp, path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    def _path(self, portal):
        account = hashlib.sha256(str(portal.auth.adsid).encode()).hexdigest()[:16]
        team = re.sub(r"[^A-Za-z0-9]", "", str(portal.team_id))
        return self.directory / f"{team}-{account}.json"

    def machine_id(self):
        path = self.directory / "machine-id"
        try:
            return str(uuid.UUID(path.read_text().strip())).upper()
        except (OSError, ValueError):
            value = str(uuid.uuid4()).upper()
            self._write(path, value)
            return value

    def _read(self, portal):
        """(private_key, cert_der) or None. A damaged file counts as none."""
        from cryptography.hazmat.primitives import serialization
        try:
            data = json.loads(self._path(portal).read_text())
            key = serialization.load_pem_private_key(data["privateKey"].encode(), None)
            der = base64.b64decode(data["certificate"])
            cert = _load(der)
            if cert is None or _public_bytes(cert.public_key()) != _public_bytes(key.public_key()):
                return None
            return key, der
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            return None

    def _save(self, portal, key, der):
        from cryptography.hazmat.primitives import serialization as s
        pem = key.private_bytes(s.Encoding.PEM, s.PrivateFormat.TraditionalOpenSSL,
                                s.NoEncryption()).decode()
        self._write(self._path(portal), json.dumps({
            "privateKey": pem, "certificate": base64.b64encode(der).decode()}))

    # ── choosing ─────────────────────────────────────────────────────────────
    @staticmethod
    def _lasts(der):
        """False when it has expired or is about to."""
        cert = _load(der)
        start = cert.not_valid_before_utc
        end = cert.not_valid_after_utc
        margin = min(timedelta(days=7), (end - start) / 7)
        return datetime.now(timezone.utc) + margin < end

    def _ours(self, entry, free_team):
        if entry.get("machineId") and str(entry["machineId"]).upper() == self.machine_id():
            return True
        return free_team and entry.get("machineName") in (MACHINE_NAME, LEGACY_MACHINE_NAME)

    def obtain(self, portal, free_team):
        """The (private_key, cert_der) to sign with; a new one only when needed."""
        with _lock:
            saved = self._read(portal)
            if saved and self._lasts(saved[1]):
                # Apple's list says whether it is still valid. If the list cannot
                # be read this raises, rather than guess and use up a certificate.
                serial = _serial(f"{_load(saved[1]).serial_number:X}")
                if any(_entry_serial(e) == serial for e in portal.list_certificates()):
                    print("[+] Using the saved development certificate")
                    return saved
            return self._create(portal, free_team)

    def _create(self, portal, free_team):
        key, csr = portal.generate_csr()
        machine_id = self.machine_id()
        try:
            created = portal.submit_csr(csr, machine_id, MACHINE_NAME)
        except Exception as error:
            if not is_certificate_limit(error):
                raise
            entries = portal.list_certificates()
            ours = sorted((e for e in entries if self._ours(e, free_team)),
                          key=lambda e: str(e.get("dateCreated", "")))
            if not ours:
                raise CertificateLimitError(portal.team_id, describe(entries)) from error
            portal.revoke_certificate(ours[0].get("serialNumber") or ours[0].get("serialNum"))
            created = portal.submit_csr(csr, machine_id, MACHINE_NAME)
        der = (certificate_der_for_key(key, [created])
               or certificate_der_for_key(key, portal.list_certificates()))
        if not der:
            raise RuntimeError("Apple did not return the new development certificate. "
                               "Try the install again in a minute.")
        self._save(portal, key, der)
        return key, der


def describe(entries):
    """What the user needs to choose between certificates."""
    out = []
    for e in entries:
        serial = e.get("serialNumber") or e.get("serialNum")
        if not serial:
            continue
        machine = e.get("machineName") or ""
        if machine == LEGACY_MACHINE_NAME:
            machine = "Botflow Companion (older version)"
        cert = _load(e.get("certContent"))
        out.append({
            "serialNumber": str(serial),
            "name": str(e.get("name") or "Apple Development"),
            "machineName": str(machine),
            "expires": cert.not_valid_after_utc.date().isoformat() if cert else None,
        })
    return out


def profile_problem(profile, cert_der, udid):
    """Why this provisioning profile will not do, or None when it will."""
    import plistlib
    try:
        start = profile.index(b"<?xml")
        data = plistlib.loads(profile[start:profile.index(b"</plist>") + 8])
    except Exception:
        return "it could not be read"
    if cert_der not in [bytes(c) for c in data.get("DeveloperCertificates", [])]:
        return "it does not include this computer's certificate"
    devices = {str(d).upper() for d in data.get("ProvisionedDevices", [])}
    if udid.upper() not in devices:
        return "it does not include this device"
    created, expires = data.get("CreationDate"), data.get("ExpirationDate")
    if created and expires:
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        # Free profiles last 7 days: an install should get close to all of them.
        margin = min(timedelta(days=30), (expires - created) * 6 / 7)
        if now + margin > expires:
            return "it expires too soon"
    return None
