# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

import json
import os
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest import mock, TestCase

import zstandard

from ..analysis_output import AnalysisOutput
from ..json_diagnostics import (
    JSONDiagnostics,
    JSONDiagnosticsException,
    LookupTable,
    TABLE_VERSION,
)
from ..pipeline.base_parser import BaseParser
from ..pipeline.pysa_taint_parser import Parser as PysaParser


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


class JSONDiagnosticsTest(TestCase):
    def setUp(self) -> None:
        self._tempdir = tempfile.TemporaryDirectory()
        self.root = Path(self._tempdir.name)

    def tearDown(self) -> None:
        self._tempdir.cleanup()

    def test_load_lookup_table_rejects_decompression_bomb(self) -> None:
        bomb_path = self.root / "bomb.db"
        # Highly compressible payload that expands past the byte cap.
        payload = b"A" * (2 * 1024 * 1024)
        bomb_path.write_bytes(zstandard.compress(payload))

        dummy_file = self.root / "shard.json"
        dummy_file.write_text("{}\n")
        diag = JSONDiagnostics(
            AnalysisOutput.from_file(str(dummy_file)),
            PysaParser,
            table_path=str(bomb_path),
        )
        with self.assertRaises(JSONDiagnosticsException) as ctx:
            diag._load_lookup_table(str(bomb_path), max_bytes=64 * 1024)
        self.assertIn("exceeds", ctx.exception.description)

    def test_load_lookup_table_rejects_corrupt_payload(self) -> None:
        bad_path = self.root / "corrupt.db"
        bad_path.write_bytes(b"not-valid-zstd")

        dummy_file = self.root / "shard.json"
        dummy_file.write_text("{}\n")
        diag = JSONDiagnostics(
            AnalysisOutput.from_file(str(dummy_file)),
            PysaParser,
            table_path=str(bad_path),
        )
        with self.assertRaises(JSONDiagnosticsException):
            diag._load_lookup_table(str(bad_path))

    def test_save_lookup_table_does_not_follow_predictable_tmp_symlink(self) -> None:
        victim = self.root / "victim.txt"
        victim.write_text("untouched")

        table_path = self.root / "json_lookup_table.db"
        predictable_tmp = self.root / "json_lookup_table.db.tmp"
        os.symlink(victim, predictable_tmp)

        dummy_file = self.root / "shard.json"
        dummy_file.write_text("{}\n")
        diag = JSONDiagnostics(
            AnalysisOutput.from_file(str(dummy_file)),
            PysaParser,
            table_path=str(table_path),
        )
        table = LookupTable(
            version=TABLE_VERSION,
            file_index={0: os.path.abspath(str(dummy_file))},
            entries={"pkg.fn": [(0, 12)]},
        )
        diag._save_lookup_table(str(table_path), table)

        self.assertEqual(victim.read_text(), "untouched")
        self.assertTrue(table_path.is_file())
        loaded = diag._load_lookup_table(str(table_path))
        self.assertIsNotNone(loaded)
        assert loaded is not None
        self.assertEqual(loaded.entries, {"pkg.fn": [[0, 12]]})

    def test_generate_lookup_table_merges_multi_shard_callables_without_shared_state(
        self,
    ) -> None:
        shard1 = self.root / "shard1.json"
        shard2 = self.root / "shard2.json"
        shard1.write_text("{}\n")
        shard2.write_text("{}\n")

        fake_results = [
            (str(shard1.resolve()), {"pkg.shared": [10]}),
            (str(shard2.resolve()), {"pkg.shared": [42]}),
        ]

        class _FakePool:
            def __init__(self, processes: object = None) -> None:
                pass

            def __enter__(self) -> "_FakePool":
                return self

            def __exit__(self, *args: object) -> None:
                pass

            def imap_unordered(self, fn: object, items: object) -> object:
                return iter(fake_results)

        output = AnalysisOutput(
            filename_specs=[str(shard1), str(shard2)],
        )
        diag = JSONDiagnostics(output, PysaParser)
        with mock.patch("sapp.json_diagnostics.Pool", _FakePool):
            table1 = diag._generate_lookup_table()
        self.assertEqual(len(table1.entries["pkg.shared"]), 2)
        self.assertEqual(
            {offset for _, offset in table1.entries["pkg.shared"]}, {10, 42}
        )

        # Second generation must not inherit state from the first.
        fake_results[:] = [(str(shard1.resolve()), {"pkg.other": [99]})]
        with mock.patch("sapp.json_diagnostics.Pool", _FakePool):
            table2 = diag._generate_lookup_table()
        self.assertNotIn("pkg.shared", table2.entries)
        self.assertEqual(table2.entries["pkg.other"], [(0, 99)])
