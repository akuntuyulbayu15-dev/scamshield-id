import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from scamshield.cli import main


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue(), err.getvalue()


class TestCli(unittest.TestCase):
    def test_benign_exit_0(self):
        code, out, _ = run_cli(["check", "Halo, sampai jumpa besok ya"])
        self.assertEqual(code, 0)
        self.assertIn("Risk level: low", out)

    def test_critical_exit_2(self):
        code, out, _ = run_cli(
            ["check", "Segera kirimkan kode OTP Anda sekarang juga"])
        self.assertEqual(code, 2)
        self.assertIn("critical", out)

    def test_json_output(self):
        code, out, _ = run_cli(
            ["check", "--json", "Klik https://bit.ly/xyz untuk hadiah"])
        data = json.loads(out)
        self.assertIn("score", data)
        self.assertIn("risk_level", data)
        self.assertTrue(data["findings"])
        self.assertIn(code, (0, 2))

    def test_file_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "msg.txt"
            path.write_text("Unduh undangan.apk sekarang", encoding="utf-8")
            code, out, _ = run_cli(["check", "--file", str(path)])
        self.assertIn("apk", out.lower())
        self.assertIn(code, (0, 2))

    def test_empty_input_error_exit_1(self):
        code, _, err = run_cli(["check", "   "])
        self.assertEqual(code, 1)
        self.assertIn("empty", err)

    def test_missing_file_error_exit_1(self):
        code, _, err = run_cli(["check", "--file", "/nonexistent/msg.txt"])
        self.assertEqual(code, 1)
        self.assertIn("error", err)


if __name__ == "__main__":
    unittest.main()
