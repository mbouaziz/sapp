# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

# pyre-strict

import unittest

from ... import errors
from ..prophecy_parser import Parser as ProphecyParser
from ..pysa_taint_parser import Parser as PysaTaintParser


class ParserCorrectnessTest(unittest.TestCase):
    def test_pysa_extract_filename_does_not_match_sibling_prefix(self) -> None:
        parser = PysaTaintParser(repo_dirs={"/repo"})
        self.assertEqual(parser._extract_filename("/repo/foo.py"), "foo.py")
        with self.assertRaises(errors.AIException):
            parser._extract_filename("/repo2/foo.py")

    def test_pysa_extract_filename_prefers_matching_sibling_repo_dir(self) -> None:
        parser = PysaTaintParser(repo_dirs={"/repo", "/repo2"})
        self.assertEqual(parser._extract_filename("/repo2/bar.py"), "bar.py")

    def test_prophecy_extract_filename_does_not_match_sibling_prefix(self) -> None:
        parser = ProphecyParser(repo_dirs={"/repo"})
        self.assertEqual(parser._extract_filename("/repo/foo.php"), "foo.php")
        self.assertEqual(parser._extract_filename("/repo2/foo.php"), "/repo2/foo.php")
