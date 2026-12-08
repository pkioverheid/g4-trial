import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from certbit.config import Config, PDSLocation


class TestConfig(unittest.TestCase):

    def test_default_values(self):
        config = Config()

        self.assertEqual(config.log_filename, "ca/events.txt")
        self.assertEqual(
            config.ca_issuers_base_url,
            "http://cert.pkioverheid.nl",
        )
        self.assertEqual(
            config.crl_distribution_points_base_url,
            "http://crl.pkioverheid.nl",
        )
        self.assertEqual(config.crl_renewal_hours, 48)
        self.assertEqual(
            config.pds_location,
            PDSLocation(
                url="https://www.github.com/pkioverheid/g4-trial",
                language="en",
            ),
        )

    def test_to_dict(self):
        config = Config(
            base_dir="myca",
            log_filename="test-ca/events.txt",
            ca_issuers_base_url="https://cert.example.com",
            crl_distribution_points_base_url="https://crl.example.com",
            crl_renewal_hours=24,
            pds_location=PDSLocation(
                url="https://example.com/pds",
                language="nl",
            ),
        )

        self.assertEqual(
            config.to_dict(),
            {
                "baseDir": "myca",
                "logFilename": "test-ca/events.txt",
                "caIssuersBaseUrl": "https://cert.example.com",
                "cRLDistributionPointsBaseUrl": "https://crl.example.com",
                "crlRenewalHours": 24,
                "pdsLocation": {
                    "url": "https://example.com/pds",
                    "language": "nl",
                },
            },
        )

    def test_from_yaml(self):
        yaml_data = """
baseDir: test-ca
logFilename: test-ca/events.txt
caIssuersBaseUrl: https://cert.example.com
cRLDistributionPointsBaseUrl: https://crl.example.com
crlRenewalHours: 24
pdsLocation:
    url: https://example.com/pds
    language: nl
"""

        config = Config.from_yaml(yaml_data)

        self.assertEqual(
            config.log_filename,
            "test-ca/events.txt",
        )
        self.assertEqual(
            config.ca_issuers_base_url,
            "https://cert.example.com",
        )
        self.assertEqual(
            config.crl_distribution_points_base_url,
            "https://crl.example.com",
        )
        self.assertEqual(config.crl_renewal_hours, 24)
        self.assertEqual(
            config.pds_location,
            PDSLocation(
                url="https://example.com/pds",
                language="nl",
            ),
        )

    def test_from_yaml_rejects_invalid_schema(self):
        yaml_data = """
baseDir: test-ca
unknownField: value
"""

        with self.assertRaises(SyntaxError):
            Config.from_yaml(yaml_data)

    def test_from_file_uses_yaml_deserialization(self):
        yaml_data = """
baseDir: test-ca
logFilename: test-ca/events.txt
caIssuersBaseUrl: https://cert.example.com
cRLDistributionPointsBaseUrl: https://crl.example.com
crlRenewalHours: 24
pdsLocation:
    url: https://example.com/pds
    language: nl
"""
        with TemporaryDirectory() as temp_dir:
            filename = Path(temp_dir) / "config.yaml"
            filename.write_text(yaml_data, encoding="utf-8")

            config = Config.from_file(str(filename))

        self.assertEqual(config.base_dir, "test-ca")
