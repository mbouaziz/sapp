# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import TestCase

from ..schema import Query


class EditorLinkTest(TestCase):
    def setUp(self) -> None:
        self._tempdir = tempfile.TemporaryDirectory()
        self.root = Path(self._tempdir.name).resolve()
        self.sample = self.root / "dir with space" / "a#b?c.py"
        self.sample.parent.mkdir(parents=True)
        self.sample.write_text("x = 1\n")

    def tearDown(self) -> None:
        self._tempdir.cleanup()

    def _resolve(self, editor_schema: Any, rel_path: str) -> Any:
        info = SimpleNamespace(
            context={
                "source_directory": str(self.root),
                "editor_schema": editor_schema,
            }
        )
        # pyrefly: ignore [bad-argument-type]
        return Query().resolve_file(info, path=rel_path)[0]

    def test_valid_editor_schema_percent_encodes_path(self) -> None:
        result = self._resolve("vscode:", "dir with space/a#b?c.py")
        self.assertIsNotNone(result.editor_link)
        self.assertTrue(result.editor_link.startswith("vscode://file/"))
        self.assertIn("dir%20with%20space/a%23b%3Fc.py", result.editor_link)
        self.assertNotIn("#", result.editor_link)
        self.assertNotIn("?", result.editor_link)

    def test_disallowed_and_malformed_editor_schemes_rejected(self) -> None:
        for bad_schema in (
            "javascript:",
            "JavaScript:",
            "data:",
            "vbscript:",
            "http:",
            "https:",
            "file:",
            "vscode://evil.com?",
            "not a scheme:",
            "",
            None,
        ):
            result = self._resolve(bad_schema, "dir with space/a#b?c.py")
            self.assertIsNone(result.editor_link, msg=repr(bad_schema))
