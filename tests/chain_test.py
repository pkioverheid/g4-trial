import os
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from certbit import CertificateAuthority, Config
from certbit.chain import build_chain, write_full_chain


def certificate(subject, key, issuer, signing_key):
    now = datetime.now(timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name.from_rfc4514_string(f"CN={subject}"))
        .issuer_name(x509.Name.from_rfc4514_string(f"CN={issuer}"))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=1))
        .sign(signing_key, hashes.SHA256())
    )


class TestChain(unittest.TestCase):
    def setUp(self):
        root, intermediate, leaf = (ec.generate_private_key(ec.SECP256R1()) for _ in range(3))
        self.root = certificate("Root", root, "Root", root)
        self.intermediate = certificate("Issuer", intermediate, "Root", root)
        self.leaf = certificate("Leaf", leaf, "Issuer", intermediate)
        self.wrong = certificate("Issuer", leaf, "Root", root)

    def test_orders_public_certificates_and_checks_signatures(self):
        chain = build_chain(self.leaf, [self.wrong, self.root, self.intermediate])
        self.assertEqual(chain, [self.leaf, self.intermediate, self.root])

    def test_missing_or_wrong_issuer(self):
        for issuers in ([self.intermediate], [self.wrong, self.root]):
            with self.subTest(issuers=issuers), self.assertRaises(ValueError):
                build_chain(self.leaf, issuers)

    def test_rejects_cycles_and_ambiguous_issuers(self):
        a, b = (ec.generate_private_key(ec.SECP256R1()) for _ in range(2))
        first = certificate("A", a, "B", b)
        second = certificate("B", b, "A", a)
        with self.assertRaisesRegex(ValueError, "Cycle"):
            build_chain(first, [first, second])
        with self.assertRaisesRegex(ValueError, "found 2"):
            build_chain(first, [second, certificate("B", b, "B", b)])

    def test_writes_chain_and_separate_root_without_private_keys(self):
        with TemporaryDirectory() as directory:
            ca = CertificateAuthority(Config(base_dir=directory))
            leaf = ca.init_key_pair("Leaf")
            leaf.certificate = self.leaf
            issuer = ca.init_key_pair("Issuer")
            root = ca.init_key_pair("Root")
            Path(issuer.derfile).write_bytes(self.intermediate.public_bytes(serialization.Encoding.DER))
            Path(root.pemfile).write_bytes(self.root.public_bytes(serialization.Encoding.PEM))
            files = {
                os.path.join("enrollment", "Issuer.yaml"): {"profile": "issuer", "subject": {"CN": "Issuer"}},
                os.path.join("enrollment", "Root.yaml"): {"profile": "root", "subject": {"CN": "Root"}},
                "issuer": {"issuer": "Root.yaml"},
                "root": {"issuer": "Root.yaml"},
            }
            with patch("certbit.chain.load_yaml", side_effect=files.__getitem__):
                write_full_chain(ca, leaf, {"issuer": "Issuer.yaml"})
            self.assertEqual(x509.load_pem_x509_certificates(Path(leaf.pemfile).read_bytes()), [self.leaf, self.intermediate])
            self.assertEqual(x509.load_pem_x509_certificate(Path(root.pemfile).read_bytes()), self.root)
