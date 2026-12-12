import unittest
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa

from certbit import CertificateAuthority, Config
from certbit.keypair import KeyPair
from certbit.util import load_yaml


class TestMemorySigning(unittest.TestCase):
    def test_sign_with_named_keys_and_no_key_files(self):
        with TemporaryDirectory() as directory:
            ca = CertificateAuthority(Config(base_dir=directory, log_filename=str(Path(directory) / "events.txt")))
            profile = load_yaml("testdata/G4TRIALEEEUTLGSigsLP2025_profile.yaml")
            enrollment = load_yaml("testdata/G4TRIALEEEUTLGSigsLP2025_enrollment.yaml")
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            issuer = KeyPair.with_contents(key, key.public_key(), None, basename="issuer")
            ca.issue_service.sign(profile, enrollment, enrollment, issuer, issuer)

            public_key = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
            unnamed = KeyPair.with_contents(None, public_key, None)
            with self.assertRaisesRegex(ValueError, "basename"):
                ca.issue_service.sign(profile, enrollment, enrollment, unnamed, issuer)
            self.assertIsNone(unnamed.certificate)

            subject = KeyPair.with_contents(None, public_key, None, basename="leaf")
            profile = load_yaml("testdata/G4TRIALEEEUTLGSigsLP2025_profile.yaml")
            profile["validity"]["notAfter"] = "issuer-1d"
            cert = ca.issue_service.sign(profile, enrollment, enrollment, subject, issuer)

            cert.verify_directly_issued_by(issuer.certificate)
            self.assertEqual(cert.not_valid_after_utc, issuer.certificate.not_valid_after_utc - timedelta(days=1, seconds=1))
            aia = cert.extensions.get_extension_for_class(x509.AuthorityInformationAccess).value
            self.assertEqual(aia[0].access_location.value, "http://cert.pkioverheid.nl/issuer.cer")
            self.assertEqual(ca.event_log.lookup(cert.issuer.rfc4514_string(), cert.serial_number), ("issuer", "leaf"))
            self.assertEqual(list((Path(directory) / "private").iterdir()), [])
            self.assertEqual(list((Path(directory) / "certs").iterdir()), [])

    def test_invalid_basename(self):
        for name in ("", "..", "../issuer", "issuer/key", "issuer;other", "issuer\nother"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                KeyPair.with_contents(None, None, None, basename=name)
