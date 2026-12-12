import logging

from certbit import ra
from certbit.util import output_errors


def validate(enrollment: dict, profile: dict) -> None:
    """Display profile errors for command-line callers."""
    try:
        ra.validate(enrollment, profile)
    except ra.ValidationError as exc:
        logging.getLogger(__name__).fatal("Enrollment is invalid for specified certificate profile ❌")
        output_errors(exc.errors)
        raise
