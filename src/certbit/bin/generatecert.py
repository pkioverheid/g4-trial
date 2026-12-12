import argparse
import logging
import os
import sys

from cryptography.hazmat.primitives import serialization

from certbit.bin.validation import validate
from certbit.ca import CertificateAuthority
from certbit.cert import IssuerNotFoundError
from certbit.chain import write_full_chain
from certbit.config import Config
from certbit.util import load_yaml

logging.basicConfig(stream=sys.stdout, level=logging.INFO)
logger = logging.getLogger("generate-cert")


def main(raw_args=None):

    parser = argparse.ArgumentParser()
    parser.add_argument('--profile-override', action="store", help="Override Certificate Profile in enrollments")
    parser.add_argument('--issuer-password', action="store", help="Password to decrypt issuer's private key")
    parser.add_argument('--subject-password', action="store", help="Password to encrypt subject's private key")
    parser.add_argument('--write-full-chain', action="store_true",
                        help="Write a PEM encoded file containing the entire chain, excluding the root, and write the Root to its own PEM encoded file")
    parser.add_argument('enrollments', nargs='+', help="Enrollments to process")
    args = parser.parse_args(raw_args)

    config = Config.from_file("config.yaml")
    ca = CertificateAuthority(config)
    issue_service = ca.issue_service

    for filename in args.enrollments:
        logger.info(f"Processing {filename}")

        subject_keys = ca.init_key_pair(filename)
        if subject_keys.exists():
            logger.error(f"Some files already exist for {filename}, skipping")
            continue

        enrollment = load_yaml(filename)
        leaf_profile = load_yaml(args.profile_override or enrollment['profile'])

        validate(enrollment, leaf_profile)

        # Find issuer keypair by its DN from its enrollment
        issuer = load_yaml(os.path.join('enrollment', leaf_profile['issuer']))
        issuer_keys = ca.init_key_pair(os.path.splitext(leaf_profile['issuer'])[0])

        # Load or create cryptografic materials
        selfsigned = issuer['subject'] == enrollment['subject']
        if selfsigned:
            logger.debug("Issuing a self signed certificate")
            try:
                issuer_keys.load()
                print(f"KeyPair for {issuer_keys} already exists, skipping")
                continue
            except FileNotFoundError:
                # NOTE: use the subject password as it is used to encrypt the private key
                issuer_keys.generate_private_key(leaf_profile, password=args.subject_password)
                subject_keys = issuer_keys
        else:
            try:
                issuer_keys.load(password=args.issuer_password)
            except FileNotFoundError as e:
                raise IssuerNotFoundError(
                    f"Cannot find keys of {issuer_keys} for signing operation, please generate it first") from e

            try:
                subject_keys.load()
            except FileNotFoundError:
                logger.debug("Generating new key pair for subject")
                subject_keys.generate_private_key(leaf_profile, password=args.subject_password)

        # Issue and sign certificate
        cert = issue_service.sign(leaf_profile, enrollment, issuer, subject_keys, issuer_keys)

        # Write issued certificate to disk
        filename = subject_keys.derfile
        with open(filename, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.DER))

        ca.event_log.log_issued_cert(issuer_keys, subject_keys)

        if args.write_full_chain:
            write_full_chain(ca, subject_keys, leaf_profile)

        logger.info(f"Certificate issued and saved to {filename}")


if __name__ == "__main__":
    main()
