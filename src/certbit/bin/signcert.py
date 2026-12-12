import argparse
import glob
import logging
import os
import sys

import yaml
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.x509 import load_pem_x509_csr
from jschon import JSON, JSONSchema, create_catalog

from certbit.bin.validation import validate
from certbit.ca import CertificateAuthority
from certbit.chain import write_full_chain
from certbit.config import Config
from certbit.names import generate_basename
from certbit.util import load_yaml

logging.basicConfig(stream=sys.stdout, level=logging.INFO)
logger = logging.getLogger("sign-cert")


def _find_profile_for(enrollment: dict) -> str:
    """
    Find a match profile for indicted enrollment
    :param enrollment:
    :return: a filename of a matching profile
    :exception ValueError if none or multiple profile matches were found
    """
    create_catalog("2020-12")
    matches = []
    profilefilenames = glob.glob(os.path.join('profiles', '*.yaml'))
    for profilefilename in profilefilenames:
        schema = JSONSchema(load_yaml(profilefilename)['validations'])
        result = schema.evaluate(JSON(enrollment))
        if result.valid:
            matches.append(profilefilename)
    if not matches:
        raise ValueError('No matching certificate profile was found, please verify manually the CSR')
    if len(matches) > 1:
        raise ValueError(
            'Multiple certificate profiles found. Please specify the correct profile using the --profile switch. ')
    return matches[0]


def main():

    parser = argparse.ArgumentParser()
    parser.add_argument('--issuer-password', action="store", help="Password to decrypt issuer's private key")

    parser.add_argument('--write-enrollment', action="store", help="Convert provided CSRs to enrollment data, and write to specified file. Do not sign a certificate. Use this option to override any subject or subjectAlternateName information in the CSRs by using the --enrollment flag on a second run of sign-cert. Ignores all other arguments. ")

    parser.add_argument('--write-full-chain', action="store_true", help="Write a PEM encoded file containing the entire chain, excluding the root, and write the Root to its own PEM encoded file")
    parser.add_argument('csrs', nargs='+', help="CSRs to process")

    group = parser.add_mutually_exclusive_group()
    group.add_argument('--profile', help="Path to a profile file to sign the CRS with")
    group.add_argument('--enrollment', help="Path to an enrollment file to use in the certificate. Overrides any information in the CSR, except for the public key")

    args = parser.parse_args()

    config = Config.from_file("config.yaml")
    ca = CertificateAuthority(config)

    request_service = ca.request_service
    issue_service = ca.issue_service

    for csrfile in args.csrs:

        logger.info(f"Processing {csrfile}")

        with open(csrfile, "rb") as f:
            csr = load_pem_x509_csr(f.read())

        # Verify the CSR cryptografically
        try:
            request_service.verify(csr)
        except InvalidSignature:
            logger.fatal(f"{csrfile} signature is invalid, exiting ❌")
            sys.exit(1)
        except UnsupportedAlgorithm:
            logger.fatal(f"{csrfile} signature algorithm is not supported, exiting ❌")
            sys.exit(1)

        if not args.enrollment:
            # No enrollment file was provided, rebuild from CSR data to allow verification one set of code
            enrollment = request_service.rebuild_enrollment(csr)
            try:
                enrollment['profile'] = args.profile or _find_profile_for(enrollment)
            except ValueError as e:
                raise ValueError(f'Unable to find exactly one certificate profile for {csrfile}') from e

            if args.write_enrollment:
                # Only write the enrollment file. Don't validate data against the certificate profile as this option
                # may be used to correct an incorrect CSR
                if os.path.isfile(args.write_enrollment):
                    logger.fatal(f"Cannot write enrollment, file {args.write_enrollment} exists. Please remove it first")
                    sys.exit(1)

                with open(args.write_enrollment, "w") as f:
                    yaml.dump(enrollment, f)

                logger.info(f"Wrote enrollment to {args.write_enrollment}")

                continue

        # Validate CSR against the profile (which requires the enrollment)
        else:
            enrollment = load_yaml(args.enrollment)

        # Load the associated profile and validate
        subject_profile = load_yaml(enrollment['profile'])
        validate(enrollment, subject_profile)

        # Load subject public key from CSR
        subject_keys = (
            ca
            .init_key_pair(csrfile)
            .load_from_csr(csr)
        )

        # Load issuer's keys
        issuer_profile = load_yaml(os.path.join('enrollment', subject_profile['issuer']))
        issuer_keys = ca.init_key_pair(generate_basename(issuer_profile['subject']))
        try:
            issuer_keys.load(password=args.issuer_password)
        except FileNotFoundError:
            logger.fatal(f"Cannot find keys of {issuer_keys} for signing operation, please generate it first")
            sys.exit(1)

        # Issue the certificate
        cert = issue_service.sign(subject_profile, enrollment, issuer_profile, subject_keys, issuer_keys)

        # Write issued certificate to disk
        filename = subject_keys.derfile
        with open(filename, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.DER))

        ca.event_log.log_issued_cert(issuer_keys, subject_keys)

        if args.write_full_chain:
            write_full_chain(ca, subject_keys, subject_profile)

        logger.info(f"Certificate issued and saved to {filename}")


if __name__ == "__main__":
    main()
