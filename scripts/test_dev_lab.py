"""Checks selected by the dev lab quick gate."""

import os
from pathlib import Path
import subprocess
import unittest


ROOT = Path(__file__).resolve().parent.parent


class QuickSelection(unittest.TestCase):
    def test_requires_the_exact_quick_selector(self):
        result = subprocess.run(['node', 'scripts/check-serve-options.mjs', '--quik'], cwd=ROOT,
                                env=dict(os.environ, CHROME=''), capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn('[--quick]', result.stderr)
