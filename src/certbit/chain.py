import logging
import os
from collections.abc import Iterable

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization

from certbit.ca import CertificateAuthority

from .keypair import KeyPair
from .names import generate_basename
from .util import load_yaml

logger = logging.getLogger(__name__)


def _issued_by(cert: x509.Certificate, issuer: x509.Certificate) -> bool:
    if cert.issuer != issuer.subject:
        return False
    try:
        cert.verify_directly_issued_by(issuer)
    except (InvalidSignature, ValueError):
        return False
    return True


def build_chain(leaf: x509.Certificate, issuers: Iterable[x509.Certificate]) -> list[x509.Certificate]:
    """Order a single chain from leaf through self-signed root.

    Check issuer names and signatures for bundling. Callers remain responsible
    for trust and certificate policy validation.
    """
    candidates = set(issuers)
    chain = [leaf]
    current = leaf
    while not _issued_by(current, current):
        parents = [candidate for candidate in candidates if _issued_by(current, candidate)]
        if len(parents) != 1:
            raise ValueError(f"Expected one issuer for {current.subject}, found {len(parents)}")
        current = parents[0]
        if current in chain:
            raise ValueError("Cycle in certificate chain")
        chain.append(current)
    return chain


def write_full_chain(ca: CertificateAuthority, subject_keys: KeyPair, leaf_profile: dict) -> None:
    """
    Writes the full certificate chain for subject
    :param subject_keys:
    :param leaf_profile:
    :return: None
    """
    with open(subject_keys.pemfile, "wb") as f:
        # First write the leaf
        f.write(subject_keys.certificate.public_bytes(serialization.Encoding.PEM))

        # Then find our way up the hierarchy, excluding the root certificate
        issuer = leaf_profile['issuer']
        for _ in range(10):
            issuer_enrollment = load_yaml(os.path.join('enrollment', issuer))
            issuer_profile = load_yaml(issuer_enrollment['profile'])
            issuer_basename = generate_basename(issuer_enrollment['subject'])

            issuer_keys = ca.init_key_pair(issuer_basename).load_certificate()

            if issuer_profile['issuer'] == f'{issuer_basename}.yaml':
                # Write the Root its own PEM file
                with open(issuer_keys.pemfile, "wb") as rf:
                    rf.write(issuer_keys.certificate.public_bytes(serialization.Encoding.PEM))
                break

            f.write(issuer_keys.certificate.public_bytes(serialization.Encoding.PEM))

            # Setup for next iteration
            issuer = issuer_profile['issuer']

    logger.info(f"Certificate chain file saved to {subject_keys.pemfile}")
