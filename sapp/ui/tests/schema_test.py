# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.


import tempfile
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast, Optional
from unittest import TestCase

from ..schema import Query


class SchemaResolveFileTest(TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve()
        self.source_dir = self.root / "src"
        self.source_dir.mkdir()
        self.outside_dir = self.root / "src_outside"
        self.outside_dir.mkdir()

        (self.source_dir / "hello.txt").write_text("hello world\n")
        (self.source_dir / "sub").mkdir()
        (self.source_dir / "sub" / "nested.py").write_text("x = 1\n")
        self.outside_file = self.outside_dir / "secret.txt"
        self.outside_file.write_text("top secret\n")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _info(self, editor_schema: Optional[str] = None) -> Any:
        context: dict[str, Any] = {"source_directory": str(self.source_dir)}
        if editor_schema is not None:
            context["editor_schema"] = editor_schema
        return cast(Any, SimpleNamespace(context=context))

    def test_resolve_file_valid_relative(self) -> None:
        query = Query()
        files = query.resolve_file(self._info(), path="hello.txt")
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0].path, "hello.txt")
        self.assertEqual(files[0].contents, "hello world\n")
        self.assertIsNone(files[0].editor_link)

        nested = query.resolve_file(
            self._info(editor_schema="vscode:"), path="sub/nested.py"
        )
        self.assertEqual(len(nested), 1)
        self.assertEqual(nested[0].contents, "x = 1\n")
        self.assertEqual(
            nested[0].editor_link,
            f"vscode://file/{self.source_dir / 'sub' / 'nested.py'}",
        )

    def test_resolve_file_blocks_absolute_path(self) -> None:
        query = Query()
        with self.assertRaises(FileNotFoundError):
            query.resolve_file(self._info(), path=str(self.outside_file))

    def test_resolve_file_blocks_dotdot_traversal(self) -> None:
        query = Query()
        for bad_path in (
            "../src_outside/secret.txt",
            "sub/../../src_outside/secret.txt",
            "..",
        ):
            with self.subTest(path=bad_path):
                with self.assertRaises(FileNotFoundError):
                    query.resolve_file(self._info(), path=bad_path)

    def test_resolve_file_blocks_symlink_escape(self) -> None:
        escape_link = self.source_dir / "escape.txt"
        escape_link.symlink_to(self.outside_file)
        query = Query()
        with self.assertRaises(FileNotFoundError):
            query.resolve_file(self._info(), path="escape.txt")

    def test_resolve_file_blocks_nul_byte(self) -> None:
        query = Query()
        for bad_path in ("hello.txt\x00.py", "\x00"):
            with self.subTest(path=bad_path):
                with self.assertRaises(FileNotFoundError):
                    query.resolve_file(self._info(), path=bad_path)

    def test_resolve_file_blocks_directory_and_missing(self) -> None:
        query = Query()
        for bad_path in ("sub", ".", "", "does_not_exist.txt"):
            with self.subTest(path=bad_path):
                with self.assertRaises(FileNotFoundError):
                    query.resolve_file(self._info(), path=bad_path)
