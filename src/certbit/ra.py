from jschon import JSON, JSONSchema, create_catalog

from .util import iter_errors


class ValidationError(ValueError):
    """Enrollment errors with an instanceLocation and error message for each failed check."""

    def __init__(self, errors: list[dict]):
        super().__init__("Enrollment is invalid for specified certificate profile")
        self.errors = errors


def validate(enrollment: dict, profile: dict) -> None:
    """Raise ValidationError if the enrollment fails the profile's schema checks."""
    create_catalog("2020-12")
    schema = JSONSchema(profile['validations'])
    result = schema.evaluate(JSON(enrollment))
    if not result.valid:
        raise ValidationError(list(iter_errors(result.output("detailed")["errors"])))
