# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

# pyre-strict

import io
import unittest
from typing import List

from ... import errors
from ...analysis_output import ContextPropagation
from ..mariana_trench_parser import Parser as MarianaTrenchParser
from ..propagate_context_to_leaf_frames import PropagateContextToLeafFrames
from ..prophecy_parser import Parser as ProphecyParser
from ..pysa_taint_parser import Parser as PysaTaintParser


class _NoReadlinesStringIO(io.StringIO):
    def readlines(self, hint: int = -1) -> List[str]:
        raise AssertionError(
            "parse_handle must stream lines instead of calling readlines()"
        )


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

    def test_mariana_trench_parse_handle_streams_lines(self) -> None:
        parser = MarianaTrenchParser()
        handle = _NoReadlinesStringIO("// header\n{}\n")
        self.assertEqual(list(parser.parse_handle(handle)), [])

    def test_propagate_context_is_root_port_matches_root_prefix(self) -> None:
        step = PropagateContextToLeafFrames(
            ContextPropagation(
                code=1,
                pattern="ctx",
                frame_type="precondition",
                ignore_callee_port_and_location=False,
            )
        )
        self.assertTrue(step._is_root_port("root"))
        self.assertTrue(step._is_root_port("root:subkind"))
        self.assertFalse(step._is_root_port("port:0"))
        self.assertFalse(step._is_root_port("formal(0)"))
