"""Certificate reuse, profile checks and who may call the engine. No network."""
import base64
import http.client
import json
import os
import plistlib
import ssl
import stat
import sys
import tempfile
import threading
import traceback
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).parent / "signer"))
import apple_account
import companion
import signing_identity as si
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding

UDID = "00008120-000A1B2C3D4E5F"


class Portal(apple_account.DeveloperPortal):
    """Apple's side: a certificate list with a limit."""

    def __init__(self, limit=1, days=365, adsid="user"):
        super().__init__(SimpleNamespace(adsid=adsid))
        self.team_id, self.limit, self.days = "TEAM123456", limit, days
        self.certs, self.revoked, self.submits, self.next = [], [], 0, 0xA0
        self.content = True

    def foreign(self, name="Someone's MacBook", machine_id="other"):
        self.next += 1
        self.certs.append({"serialNumber": f"0{self.next:X}", "name": "Apple Development: Me",
                           "machineName": name, "machineId": machine_id})
        return self.certs[-1]["serialNumber"]

    def submit_csr(self, csr, machine_id, machine_name):
        self.submits += 1
        if len(self.certs) >= self.limit:
            raise apple_account.PortalError(7460, "You already have a current certificate")
        from cryptography.hazmat.primitives.asymmetric import rsa
        request = x509.load_pem_x509_csr(csr.encode())
        self.next += 1
        now = datetime.now(timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(x509.Name([])).issuer_name(x509.Name([]))
                .public_key(request.public_key()).serial_number(self.next)
                .not_valid_before(now - timedelta(hours=1)).not_valid_after(now + timedelta(days=self.days))
                .sign(CA, hashes.SHA256()))
        entry = {"serialNumber": f"0{self.next:X}", "name": "Apple Development: Me",
                 "machineName": machine_name, "machineId": machine_id,
                 "certContent": cert.public_bytes(Encoding.DER)}
        self.certs.append(entry)
        return entry if self.content else {}

    def list_certificates(self):
        return list(self.certs)

    def revoke_certificate(self, serial):
        self.revoked.append(serial)
        self.certs = [c for c in self.certs if c["serialNumber"] != serial]


CA = apple_account.DeveloperPortal(None).generate_csr()[0]


class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.store = si.SigningIdentityStore(Path(self.dir.name) / "signing")

    def test_second_install_reuses_the_certificate_after_a_restart(self):
        portal = Portal()
        first = self.store.obtain(portal)
        second = si.SigningIdentityStore(self.store.directory).obtain(portal)
        self.assertEqual(first[1], second[1])
        self.assertEqual((portal.submits, portal.revoked), (1, []))

    def test_files_are_private(self):
        self.store.obtain(Portal())
        for f in self.store.directory.iterdir():
            self.assertEqual(stat.S_IMODE(os.stat(f).st_mode), 0o600)

    def test_revoked_elsewhere_makes_a_new_one(self):
        portal = Portal()
        first = self.store.obtain(portal)
        portal.certs.clear()
        self.assertNotEqual(first[1], self.store.obtain(portal)[1])

    def test_unreadable_list_does_not_make_a_new_one(self):
        portal = Portal(limit=5)
        self.store.obtain(portal)
        def down(): raise OSError("offline")
        portal.list_certificates = down
        with self.assertRaises(OSError):
            self.store.obtain(portal)
        self.assertEqual(portal.submits, 1)

    def test_damaged_file_replaces_only_our_own_certificate(self):
        portal = Portal(limit=2)
        portal.foreign()
        self.store.obtain(portal)
        ours = portal.certs[1]["serialNumber"]
        next(self.store.directory.glob("TEAM*.json")).write_text("{")
        self.store.obtain(portal)
        self.assertEqual(portal.revoked, [ours])

    def test_expiring_certificate_is_renewed(self):
        portal = Portal()
        first = self.store.obtain(portal)
        path = self.store._path(portal)
        real, si.datetime = si.datetime, SimpleNamespace(now=lambda tz: datetime.now(tz) + timedelta(days=360))
        self.addCleanup(setattr, si, "datetime", real)
        self.assertNotEqual(first[1], self.store.obtain(portal)[1])
        self.assertTrue(path.exists())

    def test_limit_never_revokes_the_users_certificates(self):
        # Including those of older versions: an app may still depend on them.
        for name in ("Someone's MacBook", si.LEGACY_MACHINE_NAME):
            portal = Portal()
            serial = portal.foreign(name)
            with self.assertRaises(si.CertificateLimitError) as caught:
                self.store.obtain(portal)
            self.assertEqual(portal.revoked, [])
            self.assertEqual(caught.exception.certificates[0]["serialNumber"], serial)

    def test_companion_on_another_computer_is_offered_not_replaced(self):
        portal = Portal()
        si.SigningIdentityStore(Path(self.dir.name) / "laptop").obtain(portal)
        with self.assertRaises(si.CertificateLimitError) as caught:
            self.store.obtain(portal)
        self.assertEqual(portal.revoked, [])
        self.assertIn("another computer", caught.exception.certificates[0]["machineName"])

    def test_certificate_survives_a_lost_answer(self):
        portal = Portal()
        submit = portal.submit_csr
        def lost(*a):
            submit(*a)
            raise OSError("connection reset")
        portal.submit_csr = lost
        with self.assertRaises(OSError):
            self.store.obtain(portal)
        self.assertEqual(stat.S_IMODE(os.stat(self.store._path(portal, "pending")).st_mode), 0o600)
        portal.submit_csr = submit
        self.assertEqual(self.store.obtain(portal)[1], portal.certs[0]["certContent"])
        self.assertEqual((portal.submits, portal.revoked), (1, []))
        self.assertFalse(self.store._path(portal, "pending").exists())

    def test_a_late_certificate_still_fits_the_key(self):
        portal = Portal(limit=5)
        submit = portal.submit_csr
        asked = []
        def lost(csr, *a):
            asked.append(x509.load_pem_x509_csr(csr.encode()).public_key())
            raise OSError("connection reset")
        portal.submit_csr = lost
        for _ in range(2):
            with self.assertRaises(OSError):
                self.store.obtain(portal)
        self.assertEqual(asked[0], asked[1])
        portal.submit_csr = submit
        self.assertEqual(self.store.obtain(portal)[0].public_key(), asked[0])

    def test_a_certificate_listed_late_is_not_revoked(self):
        portal = Portal()
        submit, listed = portal.submit_csr, portal.list_certificates
        def lost(*a):
            submit(*a)
            raise OSError("connection reset")
        portal.submit_csr = lost
        with self.assertRaises(OSError):
            self.store.obtain(portal)
        answers = [[]]  # Apple's list lags behind once
        portal.submit_csr = submit
        portal.list_certificates = lambda: answers.pop() if answers else listed()
        self.assertEqual(self.store.obtain(portal)[1], portal.certs[0]["certContent"])
        self.assertEqual(portal.revoked, [])

    def test_a_saved_certificate_missing_from_the_list_once_is_not_revoked(self):
        portal = Portal()
        first = self.store.obtain(portal)[1]
        listed, answers = portal.list_certificates, [[]]
        portal.list_certificates = lambda: answers.pop() if answers else listed()
        self.assertEqual(self.store.obtain(portal)[1], first)
        self.assertEqual(portal.revoked, [])
        self.assertFalse(self.store._path(portal, "pending").exists())

    def test_other_errors_revoke_nothing(self):
        portal = Portal()
        portal.foreign(si.LEGACY_MACHINE_NAME)
        def fail(*_): raise apple_account.PortalError(1100, "Your session has expired; rate limit")
        portal.submit_csr = fail
        with self.assertRaises(apple_account.PortalError):
            self.store.obtain(portal)
        self.assertEqual(portal.revoked, [])

    def test_certificate_found_in_the_list_when_not_returned(self):
        portal = Portal()
        portal.content = False
        key, der = self.store.obtain(portal)
        self.assertEqual(der, portal.certs[0]["certContent"])

    def test_two_installs_at_once_make_one_certificate(self):
        portal = Portal(limit=5)
        threads = [threading.Thread(target=self.store.obtain, args=(portal,)) for _ in range(4)]
        [t.start() for t in threads]; [t.join() for t in threads]
        self.assertEqual(portal.submits, 1)

    def test_accounts_do_not_share_a_certificate(self):
        a = self.store.obtain(Portal())
        b = self.store.obtain(Portal(adsid="colleague"))
        self.assertNotEqual(a[1], b[1])


def profile(certs, devices=(UDID,), total=7, left=7):
    now = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)
    body = plistlib.dumps({"DeveloperCertificates": list(certs), "ProvisionedDevices": list(devices),
                           "CreationDate": now - timedelta(days=total - left),
                           "ExpirationDate": now + timedelta(days=left)})
    return b"cms" + body + b"signature"


class ProfileTests(unittest.TestCase):
    def signer(self, *profiles, deletable=True):
        queue, deleted = list(profiles), []
        def delete(pid):
            deleted.append(pid)
            if not deletable:
                raise apple_account.PortalError(35, "no")
        signer = object.__new__(apple_account.AppleSigner)
        signer.portal = SimpleNamespace(
            download_provisioning_profile=lambda _: (queue.pop(0), "P1"), delete_provisioning_profile=delete)
        return signer, deleted

    def test_good_profile_is_used_as_is(self):
        for good in (profile([b"c"]), profile([b"c"], total=365, left=300)):
            signer, deleted = self.signer(good)
            self.assertEqual(signer._usable_profile("A", b"c", UDID.lower()), good)
            self.assertEqual(deleted, [])

    def test_stale_profile_is_renewed(self):
        good = profile([b"c"])
        for bad in (profile([b"x"]), profile([b"c"], devices=()), profile([b"c"], left=2)):
            for deletable in (True, False):
                signer, deleted = self.signer(bad, good, deletable=deletable)
                self.assertEqual(signer._usable_profile("A", b"c", UDID), good)
                self.assertEqual(deleted, ["P1"])

    def test_wrong_certificate_never_signs_but_short_life_does(self):
        signer, _ = self.signer(profile([b"x"]), profile([b"x"]))
        with self.assertRaises(RuntimeError):
            signer._usable_profile("A", b"c", UDID)
        short = profile([b"c"], left=2)
        signer, _ = self.signer(short, short)
        self.assertEqual(signer._usable_profile("A", b"c", UDID), short)

    def test_expired_profile_never_signs(self):
        gone = profile([b"c"], left=-1)
        signer, _ = self.signer(gone, gone)
        with self.assertRaises(RuntimeError):
            signer._usable_profile("A", b"c", UDID)


class AppleConnectionTests(unittest.TestCase):
    def test_every_connection_is_verified(self):
        session = apple_account._session
        self.assertIs(session.verify, True)
        for host, own_root in (("gsa.apple.com", True), ("developerservices2.apple.com", False)):
            adapter = session.get_adapter(f"https://{host}/x")
            self.assertEqual(isinstance(adapter, apple_account._AppleRootAdapter), own_root)
        context = apple_account._AppleRootAdapter._context()
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual(len(context.get_ca_certs()), 1)


class InstallTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.ipa = str(Path(self.dir.name) / "app.ipa")
        Path(self.ipa).write_bytes(b"PK")
        self.saved = Path(self.dir.name) / "session"
        self.saved.write_text("{}")
        self.installed = SimpleNamespace(returncode=0, stdout="", stderr="")
        self.calls = []
        def install(*_):
            self.calls.append("install")
            return self.installed
        for target, name, value in (
                (companion, "_SESSION_PATH", self.saved),
                (companion.dev, "install", install),
                (companion.dev, "launch", lambda *_: SimpleNamespace(returncode=0, stdout="", stderr=""))):
            self.addCleanup(setattr, target, name, getattr(target, name))
            setattr(target, name, value)
        self.addCleanup(companion.SESSION.update, signer=None, certificateLimit=None)

    def install(self, token=lambda: None, sign=None, signer=None):
        def write(ipa, output_path, udid):
            Path(output_path).write_bytes(b"PK")
        fake = SimpleNamespace(auth=SimpleNamespace(get_xcode_token=token, adsid="me"),
                                 sign_ipa=sign or write, _get_bundle_id_from_ipa=lambda _: "com.x")
        companion.SESSION["signer"] = fake
        companion.JOBS.pop("job", None)
        companion.run_install("job", UDID, None, self.ipa, signer or fake)
        return companion.JOBS["job"]

    def test_success(self):
        self.assertEqual(self.install()["state"], "succeeded")

    def test_expired_sign_in_asks_to_sign_in_again(self):
        def expired(): raise apple_account.SessionExpired("ec=-20101")
        job = self.install(expired)
        self.assertEqual((job["state"], job["code"]), ("failed", "signInRequired"))
        self.assertIsNone(companion.SESSION["signer"])
        self.assertFalse(self.saved.exists())

    def test_no_connection_keeps_the_sign_in(self):
        def offline(): raise Exception("Couldn't reach Apple.")
        self.assertEqual(self.install(offline)["state"], "failed")
        self.assertIsNotNone(companion.SESSION["signer"])
        self.assertTrue(self.saved.exists())

    def test_app_limit_is_explained_and_nothing_is_removed(self):
        self.installed = SimpleNamespace(returncode=1, stdout="", stderr=(
            "ApplicationVerificationFailed: This device has reached the maximum number of "
            "installed apps using a free developer profile"))
        self.assertEqual(self.install()["code"], "appLimit")
        self.installed.stderr = "ApplicationVerificationFailed: bad signature"
        self.assertNotEqual(self.install().get("code"), "appLimit")
        self.assertEqual(self.calls, ["install"] * 2)
        self.assertFalse(hasattr(companion.dev, "uninstall"))

    def test_another_accounts_limit_is_not_shown(self):
        def sign(*_, **__):
            companion.SESSION["signer"] = None
            raise si.CertificateLimitError("T", [{"serialNumber": "0A"}])
        companion.SESSION["certificateLimit"] = None
        self.assertEqual(self.install(sign=sign)["code"], "certificateLimit")
        self.assertIsNone(companion.SESSION["certificateLimit"])

    def test_a_queued_install_does_not_move_to_another_account(self):
        def sign(*_, **__): self.fail("signed")
        job = self.install(sign=sign, signer=SimpleNamespace(auth=SimpleNamespace(adsid="other")))
        self.assertEqual(job["state"], "failed")
        self.assertIn("switched Apple accounts", job["error"])
        self.assertIsNotNone(companion.SESSION["signer"])

    def test_signing_in_again_or_out_during_an_install(self):
        old = SimpleNamespace(auth=SimpleNamespace(
            adsid="me", get_xcode_token=lambda: self.fail("used the old sign-in")))
        self.assertEqual(self.install(signer=old)["state"], "succeeded")
        self.calls.clear()
        def sign(_, output_path, udid):
            Path(output_path).write_bytes(b"PK")
            companion.SESSION["signer"] = None
        self.assertEqual(self.install(sign=sign)["state"], "failed")
        self.assertEqual(self.calls, [])

    def test_installed_counts_even_if_it_cannot_be_opened(self):
        for problem in (companion.dev.ToolMissing("idevicedebug"), OSError("a DLL is missing")):
            def launch(*_): raise problem
            companion.dev.launch = launch
            self.assertEqual(self.install()["state"], "succeeded")

    def test_the_saved_account_does_not_come_back_during_another_sign_in(self):
        self.saved.write_text(json.dumps({"appleId": "a@x", "adsid": "a", "idms_token": "t",
                                          "session_key": "aa==", "cookie": "aa=="}))
        restored = []
        def authenticate(*_):
            restored.append(companion._restore_session())  # the network is back
            return {"status": 1}
        class Signer:
            def __init__(self):
                self.auth = SimpleNamespace(
                    adsid="b", idms_token="t", session_key=b"k", cookie=b"c",
                    get_xcode_token=lambda: None, authenticate=authenticate,
                    needs_2fa=lambda _: True, get_2fa_type=lambda _: "trusted_device",
                    send_2fa_trusted_device=lambda: None, submit_2fa_code=lambda _: True)
        for target, name, value in ((apple_account, "AppleSigner", Signer),
                                    (companion, "_extract_team", lambda _: ("T", "free"))):
            self.addCleanup(setattr, target, name, getattr(target, name))
            setattr(target, name, value)
        self.addCleanup(companion.SESSION.update, dict(companion.SESSION))
        companion.SESSION.update(signer=None, appleId=None)
        companion.auth_login("b@x", "pw")
        self.assertEqual(restored, [False])
        self.assertFalse(companion._restore_session())
        self.assertIsNone(companion.SESSION["signer"])
        self.assertTrue(companion.auth_2fa("1").get("ok"))
        self.assertEqual(companion.SESSION["appleId"], "b@x")
        self.assertTrue(companion._restore_session())
        self.assertEqual(companion.SESSION["appleId"], "b@x")
        self.assertEqual(json.loads(self.saved.read_text())["appleId"], "b@x")

    def test_download_errors_do_not_carry_the_token(self):
        class Refuse(BaseHTTPRequestHandler):
            def do_GET(self): self.send_error(500)
            def log_message(self, *a): pass
        server = ThreadingHTTPServer(("127.0.0.1", 0), Refuse)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f"http://127.0.0.1:{server.server_port}/ipa?token=" + "s3" * 9
        for _ in range(2):  # refused by the server, then no server at all
            try:
                companion._download(url, self.ipa)
                self.fail("no error")
            except RuntimeError:
                self.assertNotIn("s3" * 9, traceback.format_exc())
            if server:
                server.shutdown(); server.server_close(); server = None

    def test_extensions_are_refused_before_apple_is_asked(self):
        with zipfile.ZipFile(self.ipa, "w") as z:
            z.writestr("Payload/A.app/PlugIns/W.appex/Info.plist", "")
        signer = object.__new__(apple_account.AppleSigner)
        signer._get_bundle_id_from_ipa = lambda _: "com.x.app"
        with self.assertRaisesRegex(RuntimeError, "widget"):
            signer.sign_ipa(self.ipa, output_path=self.ipa + ".out", udid=UDID)

    def test_a_slow_device_tool_is_a_failure_not_a_crash(self):
        r = companion.dev._run([sys.executable, "-c", "import time; time.sleep(5)"], timeout=0.2)
        self.assertEqual(r.returncode, companion.dev.TIMED_OUT)
        self.assertIn("too long", companion._install_error(r.stderr))


class ServerTests(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), companion.Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.addCleanup(companion.SESSION.update, certificateLimit=None, signer=None)

    def call(self, method, path, origin=None, host="127.0.0.1:17321", body=None):
        c = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        headers = {"Host": host, **({"Origin": origin} if origin else {})}
        c.request(method, "/botflow/v1" + path, json.dumps(body) if body else None, headers)
        r = c.getresponse()
        return r.status, r.getheader("Access-Control-Allow-Origin"), r.read()

    def test_only_botflow_and_this_machine(self):
        for origin in (None, "https://botflow.io", "https://new.botflow.io", "http://127.0.0.1:17321"):
            status, cors, _ = self.call("GET", "/auth/status", origin)
            self.assertEqual((status, cors), (200, origin))
        for origin in ("https://evil.example", "null", "https://botflow.io.evil.example"):
            for method in ("GET", "POST", "OPTIONS"):
                status, cors, _ = self.call(method, "/auth/status", origin)
                self.assertEqual((status, cors), (403, None))
        self.assertEqual(self.call("GET", "/auth/status", host="evil.example:17321")[0], 403)

    def test_control_panel_cannot_be_framed(self):
        c = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        c.request("GET", "/", headers={"Host": "127.0.0.1:17321"})
        r = c.getresponse()
        self.assertEqual((r.status, r.getheader("X-Frame-Options")), (200, "DENY"))

    def test_replacing_a_certificate_needs_the_control_panel_and_a_listed_one(self):
        revoked = []
        class P:
            def __init__(self, auth): pass
            def select_team(self, team): assert team == "T"
            def revoke_certificate(self, s): revoked.append(s)
        real, apple_account.DeveloperPortal = apple_account.DeveloperPortal, P
        self.addCleanup(setattr, apple_account, "DeveloperPortal", real)
        companion.SESSION.update(signer=SimpleNamespace(
            auth=SimpleNamespace(get_xcode_token=lambda: None)), certificateLimit={
            "teamId": "T", "certificates": [{"serialNumber": "0A"}]})
        own = "http://127.0.0.1:17321"
        path = "/certificates/replace"
        self.assertEqual(self.call("POST", path, "https://botflow.io", body={"serialNumber": "0A"})[0], 403)
        self.assertEqual(self.call("POST", path, None, body={"serialNumber": "0A"})[0], 403)
        self.assertEqual(self.call("POST", path, own, body={"serialNumber": "0B"})[0], 500)
        self.assertEqual(revoked, [])
        self.assertEqual(self.call("POST", path, own, body={"serialNumber": "0A"})[0], 200)
        self.assertEqual(revoked, ["0A"])


if __name__ == "__main__":
    unittest.main()
