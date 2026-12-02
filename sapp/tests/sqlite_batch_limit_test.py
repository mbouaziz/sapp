# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

from unittest import mock, TestCase

from sqlalchemy import func, select

from ..db import DB, DBType
from ..db_support import sqlite_max_batch_size
from ..models import create as create_tables, Issue, SharedText
from .fake_object_generator import FakeObjectGenerator


class SQLiteBatchLimitTest(TestCase):
    def test_sqlite_max_batch_size_respects_sqlite_version(self) -> None:
        with mock.patch("sapp.db_support.sqlite3.sqlite_version_info", (3, 35, 0)):
            # 19 columns (Issue) => 30000 // 19 = 1578 rows max per statement.
            self.assertEqual(sqlite_max_batch_size(19, 30000), 1578)
            self.assertEqual(sqlite_max_batch_size(2, 30000), 15000)
        with mock.patch("sapp.db_support.sqlite3.sqlite_version_info", (3, 31, 1)):
            self.assertEqual(sqlite_max_batch_size(19, 30000), 47)
            self.assertEqual(sqlite_max_batch_size(2, 30000), 450)

    def test_bulk_saver_and_merge_subbatch_on_sqlite(self) -> None:
        db = DB(DBType.MEMORY)
        create_tables(db)
        fakes = FakeObjectGenerator()

        # Save enough issues (> 1578) to exceed a single SQLite INSERT batch
        # under the 32766 SQLITE_MAX_VARIABLE_NUMBER limit, and verify both
        # BulkSaver._save_batch_and_handle_key_conflicts and PrepareMixin.merge
        # sub-batch cleanly.
        count = 2000
        for i in range(count):
            fakes.issue(handle=f"handle_{i}")
        fakes.save_all(db)

        with db.make_session() as session:
            total = session.execute(select(func.count(Issue.id))).scalar_one()
            self.assertEqual(total, count)

        texts = [fakes.callable(f"sym_{i}") for i in range(50)]
        with mock.patch("sapp.db_support.sqlite_max_batch_size", return_value=7):
            merged = list(SharedText.merge(db, texts))
            self.assertEqual(len(merged), 50)
