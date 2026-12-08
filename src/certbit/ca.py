from pathlib import Path

from certbit.cert import IssueService
from certbit.config import Config
from certbit.crl import CRLService
from certbit.csr import RequestService
from certbit.events import Eventlog
from certbit.keypair import KeyPair


class CertificateAuthority:

    def __init__(self, config: Config):
        self.config = config
        self.event_log = Eventlog(config)

    @property
    def issue_service(self) -> IssueService:
        return IssueService(self.config, self.event_log)

    @property
    def request_service(self) -> RequestService:
        return RequestService(self.config, self.event_log)

    @property
    def crl_service(self) -> CRLService:
        return CRLService(self.config, self.event_log)

    def init_key_pair(self, filename: str) -> KeyPair:
        """Create an uninitialized key pair for *filename*."""
        basename = Path(filename).stem
        base_dir = Path(self.config.base_dir)

        private_key_file = base_dir / "private" / f"{basename}.key"
        certificate_der_file = base_dir / "certs" / f"{basename}.cer"
        certificate_pem_file = base_dir / "certs" / f"{basename}.pem"

        return KeyPair.with_filenames(
            str(private_key_file),
            str(certificate_der_file),
            str(certificate_pem_file),
        )

