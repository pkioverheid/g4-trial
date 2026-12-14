import tempfile
import unittest
from pathlib import Path

from cryptography import x509

from certbit.config import Config
from certbit.events import Eventlog


class TestEventlog(unittest.TestCase):

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "events.txt"
        self.log = Eventlog(Config(base_dir=directory.name, log_filename=str(self.path)))

    def test_lookup_preserves_special_characters(self):
        for serial, value in enumerate(['CA; east', 'CA\nwest', 'CA\rnorth', 'CA "München"'], start=1):
            with self.subTest(value=value):
                dn = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, value)]).rfc4514_string()
                self.log._log_issued_cert("issuer", dn, "abcd", serial, "subject")
                self.assertEqual(self.log.lookup(dn, serial), ("issuer", "subject"))

    def test_lookup_reads_legacy_and_new_records(self):
        self.path.write_text("2025-01-01;events;INFO;issued;old;CN=Old;abcd;1;first\n", encoding="utf-8")
        self.log._log_issued_cert('new;issuer', 'CN=New', 'abcd', 2, 'second;"quoted"\nline')
        self.assertEqual(self.log.lookup("CN=Old", 1), ("old", "first"))
        self.assertEqual(self.log.lookup("CN=New", 2), ('new;issuer', 'second;"quoted"\nline'))

    def test_lookup_reads_preformatted_log_messages(self):
        self.log.log("issued;issuer;CN=External;abcd;123;enrollment")
        self.assertEqual(self.log.lookup("CN=External", 123), ("issuer", "enrollment"))

    def test_lookup_found(self):
        self.log._log_issued_cert("my_ca", "2.5.4.97=NTRNL-99999990,CN=TRIAL My TSP - G4 PKIo Priv G-TLS SYS - 2026,O=TRIAL My TSP - not for Production use,C=NL", "SOMEAKI", 12345, "myenrollmentfile1")
        self.log._log_issued_cert("my_ca", "2.5.4.97=NTRNL-99999990,CN=TRIAL My TSP - G4 PKIo Priv G-TLS SYS - 2026,O=TRIAL My TSP - not for Production use,C=NL", "SOMEAKI", 67890, "myenrollmentfile2")
        self.log._log_issued_cert("my_ca", "2.5.4.97=NTRNL-99999990,CN=TRIAL My TSP - G4 PKIo Priv G-TLS SYS - 2026,O=TRIAL My TSP - not for Production use,C=NL", "SOMEAKI", 14725, "myenrollmentfile3")
        self.log._log_issued_cert("my_ca", "2.5.4.97=NTRNL-99999990,CN=TRIAL My TSP - G4 PKIo Priv G-TLS SYS - 2026,O=TRIAL My TSP - not for Production use,C=NL", "SOMEAKI", 25836, "myenrollmentfile4")

        issuer,name = self.log.lookup("2.5.4.97=NTRNL-99999990,CN=TRIAL My TSP - G4 PKIo Priv G-TLS SYS - 2026,O=TRIAL My TSP - not for Production use,C=NL", 14725)

        self.assertEqual(issuer, "my_ca")
        self.assertEqual(name, "myenrollmentfile3")

    def test_lookup_not_found(self):
        self.log._log_issued_cert("my_ca", "2.5.4.97=NTRNL-99999990,CN=TRIAL My TSP - G4 PKIo Priv G-TLS SYS - 2026,O=TRIAL My TSP - not for Production use,C=NL", "SOMEAKI", 12345, "myenrollmentfile1")

        with self.assertRaises(ValueError):
            self.log.lookup("C=NL", 1)
