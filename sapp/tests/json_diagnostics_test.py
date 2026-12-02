# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

import json
import os
import tempfile
from typing import Any, Dict, List, Optional
from unittest import TestCase

from ..analysis_output import AnalysisOutput
from ..json_diagnostics import JSONDiagnostics, LookupTable
from ..pipeline.base_parser import BaseParser


class _RecordingParser(BaseParser):
    opened_paths: List[str] = []

    def get_json_from_file_offset(
        self, path: str, offset: int
    ) -> Optional[Dict[str, Any]]:
        self.__class__.opened_paths.append(path)
        with open(path) as handle:
            handle.seek(offset)
            return json.loads(handle.readline())


class JSONDiagnosticsPathValidationTest(TestCase):
    def setUp(self) -> None:
        _RecordingParser.opened_paths = []

    def test_tampered_lookup_table_paths_are_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            analysis_dir = os.path.join(tmpdir, "analysis")
            os.mkdir(analysis_dir)

            valid_file = os.path.join(analysis_dir, "taint-output.json")
            valid_entry = {"callable": "pkg.valid", "issue": 1}
            with open(valid_file, "w") as handle:
                handle.write(json.dumps(valid_entry) + "\n")

            outside_file = os.path.join(tmpdir, "secret.json")
            with open(outside_file, "w") as handle:
                handle.write(json.dumps({"secret": "do-not-read"}) + "\n")

            symlink_in_analysis = os.path.join(analysis_dir, "evil-link.json")
            os.symlink(outside_file, symlink_in_analysis)

            table_path = os.path.join(tmpdir, "json_lookup_table.db")
            diagnostics = JSONDiagnostics(
                AnalysisOutput.from_file(valid_file),
                _RecordingParser,
                table_path=table_path,
            )

            # Save a tampered lookup table that still includes the valid file
            # (so cache validity passes) alongside out-of-scope paths.
            tampered_table = LookupTable(
                file_index={
                    0: os.path.abspath(valid_file),
                    1: os.path.abspath(outside_file),
                    2: "/etc/passwd",
                    3: os.path.abspath(symlink_in_analysis),
                    4: os.path.join(analysis_dir, "..", "secret.json"),
                },
                entries={
                    "pkg.valid": [(0, 0)],
                    "pkg.outside": [(1, 0)],
                    "pkg.passwd": [(2, 0)],
                    "pkg.symlink": [(3, 0)],
                    "pkg.traversal": [(4, 0)],
                    "pkg.missing_id": [(99, 0)],
                },
            )
            diagnostics._save_lookup_table(table_path, tampered_table)
            diagnostics.load()

            results = diagnostics.entries("pkg.")

            self.assertEqual(results, [valid_entry])
            self.assertEqual(
                _RecordingParser.opened_paths,
                [os.path.realpath(valid_file)],
            )
