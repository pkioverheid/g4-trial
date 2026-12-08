
from importlib.resources import files

from jschon import JSONSchema, create_catalog

catalog = create_catalog("2020-12")


def read_schema(filename: str) -> JSONSchema:
    """Read an installed JSON schema without relying on the current directory."""
    data = files("certbit").joinpath("schema", filename).read_text(encoding="utf-8")
    return JSONSchema.loads(data)
