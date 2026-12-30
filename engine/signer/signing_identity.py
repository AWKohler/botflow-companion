"""The development certificate and private key Companion signs with.

A certificate is only useful together with the private key it was made for, so
both are kept, per Apple team and account, and used again for every install.
Requesting a new certificate each time fills the account's small allowance.

Certificates are revoked in two cases only:
  * it was made by this copy of Companion for this account;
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
# What versions up to 1.1.0 called themselves.
LEGACY_MACHINE_NAME = "IOSSandboxExplorer"

# Held while certificates are requested, revoked or saved.
lock = threading.RLock()


class CertificateLimitError(Exception):
    """Apple allows no further certificate, and none is ours to replace."""

    def __init__(self, team_id, certificates):
        self.team_id = team_id
        self.certificates = certificates
        super().__init__(
            "Your Apple account has no room for another development certificate. "
            "Choose one to replace in Companion's control panel "
            "(http://127.0.0.1:17321), then install again."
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

    def _path(self, portal, kind="json"):
        account = hashlib.sha256(str(portal.auth.adsid).encode()).hexdigest()[:16]
        team = re.sub(r"[^A-Za-z0-9]", "", str(portal.team_id))
        return self.directory / f"{team}-{account}.{kind}"

    def machine_id(self, portal):
        """Names this copy of Companion to Apple, differently for each account."""
        path = self.directory / "machine-id"
        try:
            value = uuid.UUID(path.read_text().strip())
        except (OSError, ValueError):
            value = uuid.uuid4()
            self._write(path, str(value))
        return str(uuid.uuid5(value, str(portal.auth.adsid))).upper()

    @staticmethod
    def _pem(key):
        from cryptography.hazmat.primitives import serialization as s
        return key.private_bytes(s.Encoding.PEM, s.PrivateFormat.TraditionalOpenSSL,
                                 s.NoEncryption()).decode()

    def _read_pending(self, portal):
        """The key of a request whose answer never arrived, if there is one."""
        from cryptography.hazmat.primitives import serialization
        try:
            return serialization.load_pem_private_key(
                self._path(portal, "pending").read_bytes(), None)
        except (OSError, ValueError, TypeError):
            return None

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
        self._write(self._path(portal), json.dumps({
            "privateKey": self._pem(key), "certificate": base64.b64encode(der).decode()}))
        self._path(portal, "pending").unlink(missing_ok=True)

    # ── choosing ─────────────────────────────────────────────────────────────
    @staticmethod
    def _lasts(der):
        """False when it has expired or is about to."""
        cert = _load(der)
        start = cert.not_valid_before_utc
        end = cert.not_valid_after_utc
        margin = min(timedelta(days=7), (end - start) / 7)
        return datetime.now(timezone.utc) + margin < end

    def _ours(self, portal, entry):
        return str(entry.get("machineId") or "").upper() == self.machine_id(portal)

    def obtain(self, portal):
        """The (private_key, cert_der) to sign with; a new one only when needed."""
        with lock:
            # Apple's list says whether the saved one is still valid. If the list
            # cannot be read this raises, rather than guess and use up another.
            return self._saved_in(portal, portal.list_certificates()) or self._create(portal)

    def _saved_in(self, portal, entries):
        """The saved identity, if Apple still lists its certificate."""
        saved = self._read(portal)
        if not saved or not self._lasts(saved[1]):
            return None
        serial = _serial(f"{_load(saved[1]).serial_number:X}")
        if not any(_entry_serial(e) == serial for e in entries):
            return None
        print("[+] Using the saved development certificate")
        return saved

    def _create(self, portal):
        pending = self._read_pending(portal)
        if pending:
            der = certificate_der_for_key(pending, portal.list_certificates())
            if der and self._lasts(der):
                self._save(portal, pending, der)
                return pending, der
        # Ask again with the same key: Apple's list can lag behind, and a
        # certificate that turns up later is only of use to the key it is for.
        key, csr = portal.generate_csr(pending)
        machine_id = self.machine_id(portal)
        # Kept before asking: if the answer is lost, the certificate is not.
        self._write(self._path(portal, "pending"), self._pem(key))
        try:
            created = portal.submit_csr(csr, machine_id, MACHINE_NAME)
        except Exception as error:
            if not is_certificate_limit(error):
                raise
            entries = portal.list_certificates()
            der = certificate_der_for_key(key, entries)
            if der and self._lasts(der):  # the earlier request, listed only now
                self._save(portal, key, der)
                return key, der
            saved = self._saved_in(portal, entries)
            if saved:  # missing from the list a moment ago
                self._path(portal, "pending").unlink(missing_ok=True)
                return saved
            ours = sorted((e for e in entries if self._ours(portal, e)),
                          key=lambda e: str(e.get("dateCreated", "")))
            if not ours:
                choices = describe(entries)
                if not choices:
                    raise RuntimeError(
                        "Apple is still handling an earlier certificate request for your "
                        "account. Try the install again in a few minutes.") from error
                raise CertificateLimitError(portal.team_id, choices) from error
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
        elif machine == MACHINE_NAME:
            machine = "Botflow Companion on another computer"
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
        if now >= expires:
            return "it has expired"
        # Free profiles last 7 days: an install should get close to all of them.
        margin = min(timedelta(days=30), (expires - created) * 6 / 7)
        if now + margin > expires:
            return "it expires too soon"
    return None
