"""Repository and package hygiene checks.

The tracked-file scan intentionally uses ``git ls-files -z`` so file names
with spaces or shell metacharacters cannot change the meaning of the check.
"""

from __future__ import annotations

import re
import subprocess
import unittest
from pathlib import Path

import pyssrfcage

ROOT = Path(__file__).resolve().parents[1]


def tracked_files():
    output = subprocess.check_output(
        ["git", "ls-files", "-z"],
        cwd=str(ROOT),
        stderr=subprocess.DEVNULL,
    )
    names = []
    for raw in output.split(b"\x00"):
        if not raw:
            continue
        name = raw.decode("utf-8")
        if "__pycache__" in name or name.endswith((".pyc", ".pyo")) or name.startswith(".git/"):
            continue
        names.append(name)
    return names


class RepositoryHygieneTests(unittest.TestCase):
    def test_git_ls_files_z_finds_tracked_files(self):
        names = tracked_files()
        self.assertGreater(len(names), 20)
        self.assertIn("src/pyssrfcage/__init__.py", names)
        self.assertIn("src/pyssrfcage/py.typed", names)

    def test_tracked_files_have_no_unicode_dashes_or_local_paths(self):
        forbidden = [
            b"\xe2\x80\x94",
            b"\xe2\x80\x93",
            b"/" + b"Users/",
            b"someone" + b"@gmail.com",
            b"handle-redacted286" + b"@gmail.com",
            b"Co-Authored" + b"-By",
        ]
        offenders = []
        for name in tracked_files():
            data = (ROOT / name).read_bytes()
            for marker in forbidden:
                if marker in data:
                    offenders.append((name, marker))
        self.assertEqual(offenders, [])

    def test_version_is_consistent(self):
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        match = re.search(r'^version = "([^"]+)"', pyproject, re.MULTILINE)
        self.assertIsNotNone(match)
        self.assertEqual(match.group(1), pyssrfcage.__version__)
        self.assertEqual(pyssrfcage.__version__, "1.1.0")

    def test_runtime_dependencies_are_empty(self):
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn("dependencies = []", pyproject)
        self.assertIn('requires-python = ">=3.9"', pyproject)

    def test_ci_covers_python_39_through_313_on_ubuntu_2404(self):
        ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("runs-on: ubuntu-24.04", ci)
        for version in ("3.9", "3.10", "3.11", "3.12", "3.13"):
            self.assertIn('"%s"' % version, ci)

    def test_publish_workflow_is_release_only_and_uses_oidc(self):
        publish = (ROOT / ".github" / "workflows" / "publish.yml").read_text(encoding="utf-8")
        self.assertIn("types: [published]", publish)
        self.assertIn("id-token: write", publish)
        self.assertIn("gh-action-pypi-publish", publish)
        self.assertNotIn("workflow_dispatch", publish)

    def test_three_examples_exist(self):
        examples = sorted((ROOT / "examples").glob("*.py"))
        self.assertEqual(len(examples), 3)

    def test_distribution_checker_exists(self):
        checker = ROOT / "scripts" / "check_dist.py"
        self.assertTrue(checker.is_file())
        self.assertIn("distribution check passed", checker.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
