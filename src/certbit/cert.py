import logging
import os

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.x509 import UnrecognizedExtension
from cryptography.x509.oid import ObjectIdentifier

from certbit import dates

from .config import Config
from .events import Eventlog
from .keypair import KeyPair, get_hash_algo
from .names import as_name
from .qc_statements import build_qc_statements_extension
from .san import build_san_extension
from .util import force_int, keys_exist

logger = logging.getLogger(__name__)


class IssuerNotFoundError(Exception):
    pass


class IssueService:

    def __init__(self, config: Config, event_log: Eventlog):
        self.config = config
        self.event_log = event_log

    def _handle_extensions(self, builder: x509.CertificateBuilder, ext: dict, enrollment: dict, subject_keys: KeyPair, ca_keys: KeyPair) -> x509.CertificateBuilder:  # noqa: C901
        if 'basicConstraints' in ext:
            builder = builder.add_extension(
                x509.BasicConstraints(
                    ca=ext['basicConstraints']['cA'],
                    path_length=ext['basicConstraints'].get('pathLenConstraint')
                ),
                critical=ext['basicConstraints'].get('critical', True)
            )

        if 'authorityKeyIdentifier' in ext:
            builder = builder.add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_keys.public_key),
                critical=ext['authorityKeyIdentifier'].get('critical', False)
            )

        if 'authorityInfoAccess' in ext:
            aia = ext['authorityInfoAccess']
            access_descriptions = []
            if 'caIssuers' in aia:
                access_descriptions.append(x509.AccessDescription(
                    x509.AuthorityInformationAccessOID.CA_ISSUERS,
                    x509.UniformResourceIdentifier(aia['caIssuers'])
                ))
                builder = builder.add_extension(
                    x509.AuthorityInformationAccess(access_descriptions),
                    critical=aia.get('critical', False)
                )

        if 'certificatePolicies' in ext:
            policies = []
            for policy in ext['certificatePolicies']['value']:
                policies.append(x509.PolicyInformation(
                    policy_identifier=ObjectIdentifier(policy['oid']),
                    policy_qualifiers=None
                ))
            builder = builder.add_extension(
                x509.CertificatePolicies(policies),
                critical=ext['certificatePolicies'].get('critical', False)
            )

        if 'extendedKeyUsage' in ext:
            ekus = []
            for entry in ext['extendedKeyUsage']['value']:
                oid = entry.get('oid') if isinstance(entry, dict) else entry
                ekus.append(ObjectIdentifier(oid))
            builder = builder.add_extension(
                x509.ExtendedKeyUsage(ekus),
                critical=ext['extendedKeyUsage'].get('critical', False)
            )

        if 'qcStatements' in ext:
            qc_ext = UnrecognizedExtension(
                ObjectIdentifier(ext['qcStatements']['oid']),  # id-pe-qcStatements
                build_qc_statements_extension(ext['qcStatements'], self.config)
            )
            builder = builder.add_extension(qc_ext, critical=ext['qcStatements'].get('critical', False))

        if 'cRLDistributionPoints' in ext:
            uris = ext['cRLDistributionPoints'].get('value', [])
            points = [
                x509.DistributionPoint(
                    full_name=[x509.UniformResourceIdentifier(uri)],
                    relative_name=None,
                    reasons=None,
                    crl_issuer=None
                )
                for uri in uris
            ]
            builder = builder.add_extension(
                x509.CRLDistributionPoints(points),
                critical=ext['cRLDistributionPoints'].get('critical', False)
            )

        if 'subjectKeyIdentifier' in ext:
            builder = builder.add_extension(
                x509.SubjectKeyIdentifier.from_public_key(subject_keys.public_key),
                critical=ext['subjectKeyIdentifier'].get('critical', False)
            )

        if 'keyUsage' in ext:
            usage_flags = ext['keyUsage']['value']
            builder = builder.add_extension(
                x509.KeyUsage(
                    digital_signature='digitalSignature' in usage_flags,
                    content_commitment='nonRepudiation' in usage_flags,
                    key_encipherment='keyEncipherment' in usage_flags,
                    data_encipherment='dataEncipherment' in usage_flags,
                    key_agreement='keyAgreement' in usage_flags,
                    key_cert_sign='keyCertSign' in usage_flags,
                    crl_sign='cRLSign' in usage_flags,
                    encipher_only='encipherOnly' in usage_flags,
                    decipher_only='decipherOnly' in usage_flags
                ),
                critical=ext['keyUsage'].get('critical', True)
            )

        if 'subjectAltNames' in enrollment:
            builder = builder.add_extension(
                    x509.SubjectAlternativeName(
                        build_san_extension(enrollment['subjectAltNames'])
                    ),
                    critical=ext.get('subjectAltNames', {}).get('critical', False)
                )

        return builder

    def sign(self, profile: dict, enrollment: dict, issuer_enrollment: dict, subject_keys: KeyPair, issuer_keys: KeyPair) -> x509.Certificate:

        issuer_name = issuer_keys.certificate.subject if issuer_keys.certificate is not None else as_name(issuer_enrollment['subject'])

        logger.debug(f"Signing certificate {as_name(enrollment['subject']).rfc4514_string()} using {issuer_name.rfc4514_string()}")

        # Resolve the subject identifier before signing so event logging cannot fail on a missing basename.
        _ = subject_keys.basename

        # Replace placeholders with actual values
        replacements = self.config.to_dict()
        replacements['issuerBaseName'] = issuer_keys.basename
        if keys_exist(profile, ['extensions', 'authorityInfoAccess', 'caIssuers']):
            profile['extensions']['authorityInfoAccess']['caIssuers'] = profile['extensions']['authorityInfoAccess']['caIssuers'] % replacements
        if keys_exist(profile, ['extensions', 'cRLDistributionPoints', 'value']):
            profile['extensions']['cRLDistributionPoints']['value'] = [value % replacements for value in profile['extensions']['cRLDistributionPoints']['value']]

        # Validity
        not_before = dates.parse_date_str(profile['validity']['notBefore'])
        not_after = dates.parse_not_after(profile['validity']['notAfter'], not_before, issuer_keys.certificate.not_valid_after_utc if issuer_keys.certificate_exists() else None)

        # Generate a random Serial number (20 octets)
        serial_number = int.from_bytes(os.urandom(20), "big") >> 1

        # Certificate Builder
        builder = (
            x509.CertificateBuilder()
            .subject_name(as_name(enrollment['subject']))
            .issuer_name(issuer_name)
            .public_key(subject_keys.public_key)
            .serial_number(serial_number)
            .not_valid_before(not_before)
            .not_valid_after(not_after)
        )

        # Build extensions
        builder = self._handle_extensions(builder, profile['extensions'], enrollment, subject_keys, issuer_keys)

        # Crypto parameter selection
        hash_algo = None
        rsa_padding = None
        if profile['signatureAlgorithm'] == 'rsassaPss':
            hash_algo = get_hash_algo(profile['hashAlgorithm'])
            rsa_padding = padding.PSS(
                                mgf=padding.MGF1(hash_algo),
                                salt_length=force_int(profile.get('saltLength', 64))
                            )

        # Sign certificate
        cert = builder.sign(
            private_key=issuer_keys.private_key,
            algorithm=hash_algo,
            rsa_padding=rsa_padding
        )

        subject_keys.certificate = cert

        self.event_log.log_issued_cert(issuer_keys, subject_keys)

        return cert
