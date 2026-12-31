# SPDX-License-Identifier: GPL-3.0-or-later
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SOURCE = Path(__file__).with_name("local_request_guard_test.cpp")


@unittest.skipUnless(shutil.which("c++"), "no C++ compiler")
class LocalRequestGuardTests(unittest.TestCase):
    def test_only_local_clients_are_allowed(self):
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "local_request_guard_test"
            subprocess.run(
                ["c++", "-std=c++20", "-Wall", "-Wextra", "-Werror", str(SOURCE), "-o", str(binary)],
                check=True,
            )
            result = subprocess.run([str(binary)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout)


if __name__ == "__main__":
    unittest.main()
