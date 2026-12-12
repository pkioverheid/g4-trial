import logging
import os
import re
from enum import StrEnum
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509 import (
    CertificateSigningRequest,
    load_der_x509_certificate,
    load_pem_x509_certificate,
)

from certbit.util import force_int


class Crypto(StrEnum):
    RSA = "rsaEncryption"


logger = logging.getLogger(__name__)


def get_hash_algo(name):
    return {
        'sha512': hashes.SHA512(),
        'sha384': hashes.SHA384(),
        'sha256': hashes.SHA256(),
    }[name.lower()]


class KeyPair:

    @classmethod
    def with_contents(
        cls, private_key: rsa.RSAPrivateKey | None, public_key: rsa.RSAPublicKey,
        certificate: x509.Certificate | None, *, basename: str | None = None,
    ) -> "KeyPair":
        """For issuance, supply a basename for URL templates and the event log."""
        if basename is not None and (basename in {".", ".."} or not re.fullmatch(r"[a-zA-Z0-9._~-]+", basename)):
            raise ValueError("Invalid key pair basename")
        instance = cls()
        instance._basename = basename
        instance.privatekeyfile = None
        instance.derfile = None
        instance.pemfile = None
        instance.private_key = private_key
        instance.public_key = public_key
        instance.certificate = certificate
        return instance

    @classmethod
    def with_filenames(cls, privatekeyfile: str, certderfile: str, certpemfile: str) -> "KeyPair":
        instance = cls()
        instance.privatekeyfile = privatekeyfile
        instance.derfile = certderfile
        instance.pemfile = certpemfile
        instance.private_key = None
        instance.public_key = None
        instance.certificate = None
        return instance

    def exists(self) -> bool:
        return self.private_key_exists() or self.certificate_exists()

    def private_key_exists(self) -> bool:
        if self.privatekeyfile is None:
            return self.private_key is not None
        return os.path.isfile(self.privatekeyfile)

    def certificate_exists(self) -> bool:
        if self.derfile is None:
            return self.certificate is not None
        return os.path.isfile(self.derfile) or os.path.isfile(self.pemfile)

    def load(self, password: str | None = None) -> "KeyPair":
        if self.public_key:
            logger.debug("Public Key already loaded")

        if not self.private_key:
            self._load_private_key(password)

        if not self.certificate:
            self._load_certificate()

        logger.debug("Loaded private key and certificate files")

        return self

    def _load_private_key(self, password: str | None = None) -> "KeyPair":
        with open(self.privatekeyfile, "rb") as f:
            if password:
                password = password.encode("utf-8")
            self.private_key = serialization.load_pem_private_key(f.read(), password=password)
        return self

    def _load_certificate(self) -> "KeyPair":
        # Load the certificate and extract the public key
        try:
            with open(self.derfile, "rb") as f:
                self.certificate = load_der_x509_certificate(f.read())
        except FileNotFoundError:
            with open(self.pemfile, "rb") as f:
                self.certificate = load_pem_x509_certificate(f.read())

        self.public_key = self.certificate.public_key()
        return self

    def generate_private_key(self, profile: dict, password: str | None = None) -> "KeyPair":
        publicKeyAlgorithm = profile['publicKeyAlgorithm']

        match publicKeyAlgorithm:
            case Crypto.RSA:
                self.private_key = rsa.generate_private_key(
                    public_exponent=force_int(profile['exponent']),
                    key_size=force_int(profile['publicKeyLength'])
                )
            case _:
                raise UnsupportedAlgorithm(f"Unsupported publicKeyAlgorithm {publicKeyAlgorithm}")

        logger.info(f"Generated keypair using {publicKeyAlgorithm}")

        self.public_key = self.private_key.public_key()

        logger.debug(f"Saving private key to {self.privatekeyfile}")

        if password:
            encryption = serialization.BestAvailableEncryption(password.encode("utf-8"))
        else:
            encryption = serialization.NoEncryption()

        with open(self.privatekeyfile, "wb") as f:
            f.write(self.private_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                encryption_algorithm=encryption
            ))

        return self

    def load_from_csr(self, csr: CertificateSigningRequest) -> "KeyPair":
        if self.private_key or self.public_key:
            raise ValueError('Some keys are already loaded, not overriding them from CSR.')

        self.public_key = csr.public_key()

        logger.info("Loaded public key from CSR")

        return self

    @property
    def basename(self):
        if self.derfile is not None:
            return Path(self.derfile).stem
        if self._basename is None:
            raise ValueError("Supply a basename when signing with in-memory keys")
        return self._basename

    def __str__(self):
        p_loaded = ""
        if self.private_key:
            p_loaded = " (loaded)"
        c_loaded = ""
        if self.certificate:
            c_loaded = " (loaded)"

        return f'KeyPair<Private Key={self.privatekeyfile}{p_loaded}, Certificate={self.derfile}{c_loaded}>'

    def __eq__(self, other):
        return (self.private_key == other.private_key and
                self.public_key == other.public_key and
                self.certificate == other.certificate and
                self.privatekeyfile == other.privatekeyfile and
                self.derfile == other.derfile and
                self.pemfile == other.pemfile)
