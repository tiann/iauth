# SPDX-License-Identifier: GPL-3.0-or-later
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "build_sileo_repo.py"


class OutputDirectoryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.debs = self.root / "out"
        self.static = self.root / "repo"
        self.debs.mkdir()
        self.static.mkdir()
        (self.static / "index.html").write_bytes(b"landing page")

    def build(self, output, *, debs=None, static=None):
        return subprocess.run(
            [
                sys.executable, str(SCRIPT),
                "--debs-dir", str(debs or self.debs),
                "--static-dir", str(static or self.static),
                "--out-dir", str(output),
            ],
            cwd=self.root,
            capture_output=True,
            text=True,
        )

    def test_output_cannot_replace_package_input(self):
        package = self.debs / "original.deb"
        package.write_bytes(b"keep this input")
        result = self.build(self.debs)
        self.assertTrue(package.is_file(), "the input package was deleted")
        self.assertEqual(package.read_bytes(), b"keep this input")
        self.assertEqual(result.returncode, 2, result.stderr)

    def test_output_cannot_contain_inputs(self):
        site = self.root / "site"
        site.mkdir()
        alias = self.root / "alias"
        alias.symlink_to(site, target_is_directory=True)
        inputs = alias / "inputs"
        inputs.mkdir()
        for option in ("debs", "static"):
            with self.subTest(option=option):
                result = self.build(site, **{option: inputs})
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertTrue(inputs.is_dir())

    def test_case_alias_cannot_replace_package_input(self):
        alias = self.debs.with_name("OUT")
        if not alias.exists():
            self.skipTest("case-sensitive filesystem")
        result = self.build(alias)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertFalse((self.debs / "Packages").exists())

    def test_output_cannot_overlap_static_assets(self):
        for output in (self.static, self.static / "site"):
            with self.subTest(output=output):
                result = self.build(output)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual((self.static / "index.html").read_bytes(), b"landing page")
                self.assertFalse((output / "debs").exists())

    def test_output_under_package_input_can_be_rebuilt(self):
        site = self.debs / "sileo-repo"
        site.mkdir()
        stale = site / "stale"
        stale.touch()
        result = self.build(site)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(stale.exists())
        self.assertEqual((site / "index.html").read_bytes(), b"landing page")
        self.assertTrue((site / "Packages").is_file())
