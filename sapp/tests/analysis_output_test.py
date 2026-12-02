# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

import json
import os
import tempfile
from pathlib import Path
from unittest import TestCase

from ..analysis_output import AnalysisOutput, AnalysisOutputError


class AnalysisOutputTest(TestCase):
    def setUp(self) -> None:
        self._tempdir = tempfile.TemporaryDirectory()
        self.root = Path(self._tempdir.name)

    def tearDown(self) -> None:
        self._tempdir.cleanup()

    def _write_metadata(self, bundle_dir: Path, payload: dict) -> None:
        bundle_dir.mkdir(parents=True, exist_ok=True)
        base = {"version": "1", "root": "/repo"}
        base.update(payload)
        (bundle_dir / "taint-metadata.json").write_text(json.dumps(base))

    def test_rejects_dotdot_and_empty_basenames_in_metadata(self) -> None:
        for bad_spec in ("..", "foo/..", ".", "foo/"):
            bundle = self.root / f"bad_{abs(hash(bad_spec))}"
            self._write_metadata(bundle, {"filename_spec": bad_spec})
            with self.assertRaises(AnalysisOutputError, msg=bad_spec):
                AnalysisOutput.from_directory(str(bundle))

    def test_rejects_symlink_escape_in_filename_spec_and_class_intervals(self) -> None:
        outside = self.root / "outside.json"
        outside.write_text("{}\n")

        bundle = self.root / "bundle_symlink"
        bundle.mkdir()
        os.symlink(outside, bundle / "models.json")
        self._write_metadata(bundle, {"filename_spec": "models.json"})
        with self.assertRaises(AnalysisOutputError):
            AnalysisOutput.from_directory(str(bundle))

        bundle2 = self.root / "bundle_intervals"
        bundle2.mkdir()
        (bundle2 / "models.json").write_text("{}\n")
        os.symlink(outside, bundle2 / "intervals.json")
        self._write_metadata(
            bundle2,
            {
                "filename_spec": "models.json",
                "class_type_intervals_filename": "intervals.json",
            },
        )
        with self.assertRaises(AnalysisOutputError):
            AnalysisOutput.from_directory(str(bundle2))

    def test_rejects_symlink_escape_in_sharded_files(self) -> None:
        outside = self.root / "outside.json"
        outside.write_text("{}\n")

        bundle = self.root / "bundle_sharded"
        bundle.mkdir()
        os.symlink(outside, bundle / "models@00000-of-00001.json")
        self._write_metadata(bundle, {"filename_spec": "models@*.json"})
        output = AnalysisOutput.from_directory(str(bundle))
        with self.assertRaises(AnalysisOutputError):
            list(output.file_names())

    def test_rejects_missing_legacy_filenames_cleanly(self) -> None:
        bundle = self.root / "bundle_empty_meta"
        self._write_metadata(bundle, {})
        with self.assertRaises(AnalysisOutputError):
            AnalysisOutput.from_directory(str(bundle))

    def test_is_sharded_ignores_at_in_parent_directory(self) -> None:
        bundle = self.root / "workspace@2" / "results"
        bundle.mkdir(parents=True)
        data_file = bundle / "models.json"
        data_file.write_text("{}\n")
        self._write_metadata(bundle, {"filename_spec": "models.json"})
        output = AnalysisOutput.from_directory(str(bundle))
        self.assertFalse(output.has_sharded())
        self.assertEqual(list(output.file_names()), [str(data_file)])

    def test_from_directory_handles_glob_metacharacters_in_path(self) -> None:
        bundle = self.root / "run[1]"
        bundle.mkdir(parents=True)
        data_file = bundle / "models.json"
        data_file.write_text("{}\n")
        self._write_metadata(bundle, {"filename_spec": "models.json"})
        output = AnalysisOutput.from_directory(str(bundle))
        self.assertEqual(list(output.file_names()), [str(data_file)])
