import os
from dataclasses import dataclass
from pathlib import Path

import yaml
from jschon import JSON
from mashumaro.config import BaseConfig
from mashumaro.mixins.yaml import DataClassYAMLMixin

from certbit.schema import read_schema
from certbit.util import output_errors


# Ensure our output directories exist
def ensure_directories(base_dir: str) -> None:
    """Create the output directories used by the repository CLI."""
    for directory in [
        base_dir,
        os.path.join(base_dir, 'private'),
        os.path.join(base_dir, 'certs'),
        os.path.join(base_dir, 'crl'),
    ]:
        os.makedirs(directory, exist_ok=True)


@dataclass(frozen=True)
class PDSLocation(DataClassYAMLMixin):
    url: str
    language: str


@dataclass(frozen=True)
class Config(DataClassYAMLMixin):
    base_dir: str = 'ca'
    log_filename: str = 'ca/events.txt'
    ca_issuers_base_url: str = 'http://cert.pkioverheid.nl'
    crl_distribution_points_base_url: str = 'http://crl.pkioverheid.nl'
    crl_renewal_hours: int = 48
    pds_location: PDSLocation = PDSLocation('https://www.github.com/pkioverheid/g4-trial', 'en')

    class Config(BaseConfig):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.serialize_by_alias = True
            self.allow_deserialization_not_by_alias = True
            self.aliases = {
                'base_dir': 'baseDir',
                'log_filename': 'logFilename',
                'ca_issuers_base_url': 'caIssuersBaseUrl',
                'crl_distribution_points_base_url': 'cRLDistributionPointsBaseUrl',
                'crl_renewal_hours': 'crlRenewalHours',
                'pds_location': 'pdsLocation',
            }

    def __post_init__(self):
        ensure_directories(self.base_dir)

    @classmethod
    def from_file(cls, filename: str) -> "Config":
        try:
            return cls.from_yaml(Path(filename).read_text(encoding="utf-8"))
        except SyntaxError as e:
            raise SyntaxError(f"Configuration file {filename} is invalid") from e

    @classmethod
    def from_yaml(cls, yaml_str: str) -> "Config":
        # Perform schema validation
        try:
            data = yaml.safe_load(yaml_str)
        except yaml.YAMLError as e:
            raise SyntaxError("Invalid YAML") from e

        schema = read_schema("config.json")

        instance = JSON(data)
        result = schema.evaluate(instance)
        if not result.valid:
            print("Invalid configuration: ")
            output_errors(result.output("detailed")["errors"])
            raise SyntaxError("Invalid configuration")

        return super().from_yaml(yaml_str)
