import unittest
from contextlib import redirect_stdout
from io import StringIO

from certbit import ra
from certbit.util import load_yaml


class TestValidation(unittest.TestCase):
    def setUp(self):
        self.enrollment = load_yaml("examples/enrollment/G4-Private-G-Other-LP-Authentication.yaml")
        self.profile = load_yaml(self.enrollment["profile"])

    def test_valid_enrollment(self):
        self.assertIsNone(ra.validate(self.enrollment, self.profile))

    def test_errors_identify_each_invalid_field(self):
        self.enrollment["subject"].update(C="invalid", O="invalid")
        with redirect_stdout(StringIO()) as output, self.assertRaises(ValueError) as caught:
            ra.validate(self.enrollment, self.profile)

        self.assertIsInstance(caught.exception, ra.ValidationError)
        errors = {error["instanceLocation"]: error["error"] for error in caught.exception.errors}
        self.assertIn("^[A-Z][A-Z]$", errors["/subject/C"])
        self.assertIn("TRIAL", errors["/subject/O"])
        self.assertEqual(output.getvalue(), "")

    def test_cli_still_prints_the_failing_field(self):
        from certbit.bin.validation import validate

        self.enrollment["subject"]["C"] = "invalid"
        with redirect_stdout(StringIO()) as output, self.assertRaises(ra.ValidationError):
            validate(self.enrollment, self.profile)
        self.assertIn("- /subject/C:", output.getvalue())
