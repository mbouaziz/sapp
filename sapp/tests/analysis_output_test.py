# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.


import json
import os
import tempfile
from pathlib import Path
from typing import Any
from unittest import TestCase

from ..analysis_output import AnalysisOutput, AnalysisOutputError


class AnalysisOutputFilenameGlobTest(TestCase):
    def _write_metadata(self, bundle_dir: Path, filename_glob: Any) -> None:
        metadata = {
            "version": "1.0",
            "root": "/repo",
            "filename_glob": filename_glob,
        }
        (bundle_dir / "taint-metadata.json").write_text(json.dumps(metadata))

    def test_valid_relative_glob(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "bundle"
            bundle.mkdir()
            (bundle / "model@0.json").write_text("{}")
            (bundle / "model@1.json").write_text("{}")
            (bundle / "other.txt").write_text("ignored")
            self._write_metadata(bundle, "model@*.json")

            output = AnalysisOutput.from_directory(str(bundle))
            self.assertEqual(
                sorted(output.file_names()),
                sorted([str(bundle / "model@0.json"), str(bundle / "model@1.json")]),
            )

    def test_valid_relative_glob_through_symlinked_bundle_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            real_bundle = Path(tmp) / "real_bundle"
            real_bundle.mkdir()
            (real_bundle / "model.json").write_text("{}")
            self._write_metadata(real_bundle, "model*.json")

            link_bundle = Path(tmp) / "link_bundle"
            os.symlink(real_bundle, link_bundle)

            output = AnalysisOutput.from_directory(str(link_bundle))
            self.assertEqual(
                list(output.file_names()),
                [str(link_bundle / "model.json")],
            )

    def test_rejects_parent_traversal_globs(self) -> None:
        for bad_glob in [
            "..",
            "../*.txt",
            "sub/../../secret.txt",
            "..\\*.txt",
            "sub\\..\\..\\secret.txt",
        ]:
            with self.subTest(bad_glob=bad_glob):
                with tempfile.TemporaryDirectory() as tmp:
                    bundle = Path(tmp) / "bundle"
                    bundle.mkdir()
                    self._write_metadata(bundle, bad_glob)
                    with self.assertRaises(AnalysisOutputError):
                        AnalysisOutput.from_directory(str(bundle))

    def test_rejects_absolute_and_drive_globs(self) -> None:
        for bad_glob in [
            "/tmp/*.txt",
            "\\tmp\\*.txt",
            "C:/tmp/*.txt",
            "C:\\tmp\\*.txt",
            "C:secret.txt",
            "\\\\server\\share\\*.txt",
        ]:
            with self.subTest(bad_glob=bad_glob):
                with tempfile.TemporaryDirectory() as tmp:
                    bundle = Path(tmp) / "bundle"
                    bundle.mkdir()
                    self._write_metadata(bundle, bad_glob)
                    with self.assertRaises(AnalysisOutputError):
                        AnalysisOutput.from_directory(str(bundle))

    def test_rejects_empty_and_non_string_globs(self) -> None:
        for bad_glob in ["", None, 123, ["model*.json"], {"glob": "*.json"}]:
            with self.subTest(bad_glob=bad_glob):
                with tempfile.TemporaryDirectory() as tmp:
                    bundle = Path(tmp) / "bundle"
                    bundle.mkdir()
                    self._write_metadata(bundle, bad_glob)
                    with self.assertRaises(AnalysisOutputError):
                        AnalysisOutput.from_directory(str(bundle))

    def test_symlink_escaping_bundle_is_filtered_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            outside = Path(tmp) / "outside"
            outside.mkdir()
            secret = outside / "secret.json"
            secret.write_text('{"secret": true}')

            bundle = Path(tmp) / "bundle"
            bundle.mkdir()
            legit = bundle / "legit.json"
            legit.write_text("{}")
            os.symlink(secret, bundle / "escape.json")
            os.symlink(legit, bundle / "internal_link.json")
            self._write_metadata(bundle, "*.json")

            output = AnalysisOutput.from_directory(str(bundle))
            names = set(output.file_names())
            self.assertIn(str(legit), names)
            self.assertIn(str(bundle / "internal_link.json"), names)
            self.assertNotIn(str(bundle / "escape.json"), names)

    def test_symlinked_subdir_escaping_bundle_is_filtered_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            outside = Path(tmp) / "outside"
            outside.mkdir()
            (outside / "secret.json").write_text('{"secret": true}')

            bundle = Path(tmp) / "bundle"
            bundle.mkdir()
            os.symlink(outside, bundle / "linkdir")
            self._write_metadata(bundle, "linkdir/*.json")

            output = AnalysisOutput.from_directory(str(bundle))
            self.assertEqual(list(output.file_names()), [])
