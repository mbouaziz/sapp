# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

# pyre-strict

import json
import tempfile
import unittest
from pathlib import Path

from click.testing import CliRunner

from ..cli import cli
from ..db import DB, DBType
from ..models import (
    create as create_models,
    Issue,
    IssueInstance,
    SharedText,
    SharedTextKind,
)
from ..source_location import SourceLocation


class LintCommandTest(unittest.TestCase):
    def test_lint_highlight_length_uses_column_span(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = str(Path(tmpdir) / "sapp.db")
            db = DB(DBType.SQLITE, dbname=db_path)
            create_models(db)
            with db.make_session() as session:
                filename = SharedText(
                    id=1, contents="pkg/app.py", kind=SharedTextKind.filename
                )
                message = SharedText(
                    id=2, contents="tainted flow", kind=SharedTextKind.message
                )
                callable_text = SharedText(
                    id=3, contents="pkg.app.run", kind=SharedTextKind.callable
                )
                issue = Issue(id=1, handle="h1", code=5001, callable_id=3)
                instance = IssueInstance(
                    id=1,
                    location=SourceLocation(line_no=12, begin_column=10, end_column=15),
                    filename_id=1,
                    callable_id=3,
                    run_id=1,
                    issue_id=1,
                    message_id=2,
                )
                session.add_all([filename, message, callable_text, issue, instance])
                session.commit()

            repo_root = Path(tmpdir) / "repo"
            target_file = repo_root / "pkg" / "app.py"
            target_file.parent.mkdir(parents=True)
            target_file.write_text("x = 1\n", encoding="utf-8")

            result = CliRunner().invoke(
                cli,
                [
                    "--database-name",
                    db_path,
                    "--repository",
                    str(repo_root),
                    "lint",
                    "--run-id",
                    "1",
                    str(target_file),
                ],
            )
            self.assertEqual(result.exit_code, 0, result.output)
            json_lines = [
                line for line in result.output.splitlines() if line.startswith("{")
            ]
            self.assertEqual(len(json_lines), 1, result.output)
            payload = json.loads(json_lines[0])
            self.assertEqual(payload["line"], 12)
            self.assertEqual(payload["col"], 10)
            self.assertEqual(payload["length"], 6)

    def test_lint_rejects_file_outside_repository(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = str(Path(tmpdir) / "sapp.db")
            db = DB(DBType.SQLITE, dbname=db_path)
            create_models(db)

            repo_root = Path(tmpdir) / "repo"
            repo_root.mkdir()
            outside = Path(tmpdir) / "outside.py"
            outside.write_text("x = 1\n", encoding="utf-8")

            result = CliRunner().invoke(
                cli,
                [
                    "--database-name",
                    db_path,
                    "--repository",
                    str(repo_root),
                    "lint",
                    "--run-id",
                    "1",
                    str(outside),
                ],
            )
            self.assertNotEqual(result.exit_code, 0)
            self.assertIn("outside repository", result.output)
