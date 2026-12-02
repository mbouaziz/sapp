# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

import os
import tempfile
from typing import Any
from unittest import mock, TestCase

from sqlalchemy import exc, text

from ..db import DB, DBType, SQLITE_BUSY_TIMEOUT_MS
from ..db_support import DBID, dbid_resolution_context
from ..models import (
    create as create_tables,
    PrimaryKey,
    PrimaryKeyGenerator,
    Run,
    RunStatus,
)


class DBConcurrencyAndReadOnlyTest(TestCase):
    def setUp(self) -> None:
        self._tempdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tempdir.name, "test.db")

    def tearDown(self) -> None:
        self._tempdir.cleanup()

    def test_sqlite_enables_wal_and_busy_timeout(self) -> None:
        db = DB(DBType.SQLITE, self.db_path)
        create_tables(db)
        with db.make_session() as session:
            journal_mode = session.execute(text("PRAGMA journal_mode")).scalar_one()
            busy_timeout = session.execute(text("PRAGMA busy_timeout")).scalar_one()
        self.assertEqual(journal_mode.lower(), "wal")
        self.assertEqual(busy_timeout, SQLITE_BUSY_TIMEOUT_MS)

    def test_sqlite_read_only_blocks_writes_and_missing_files(self) -> None:
        missing_path = os.path.join(self._tempdir.name, "does_not_exist.db")
        missing_db = DB(DBType.SQLITE, missing_path, read_only=True)
        with self.assertRaises(exc.OperationalError):
            with missing_db.make_session():
                pass
        self.assertFalse(os.path.exists(missing_path))

        rw_db = DB(DBType.SQLITE, self.db_path)
        create_tables(rw_db)

        ro_db = DB(DBType.SQLITE, self.db_path, read_only=True)
        with ro_db.make_session() as session:
            query_only = session.execute(text("PRAGMA query_only")).scalar_one()
            self.assertEqual(query_only, 1)
            session.add(Run(status=RunStatus.finished))
            with self.assertRaises(exc.OperationalError):
                session.commit()

    def test_dbid_resolution_context_restores_on_exception(self) -> None:
        orig_resolve = DBID.resolve_provisional
        dbid = DBID()
        with self.assertRaises(RuntimeError):
            with dbid_resolution_context():
                dbid.resolve_provisional(42)
                self.assertEqual(dbid._id, 42)
                raise RuntimeError("boom")
        self.assertIs(DBID.resolve_provisional, orig_resolve)
        self.assertIsNone(dbid._id)
        self.assertFalse(dbid._frozen)

    def test_lock_pk_with_retries_rolls_back_before_retry(self) -> None:
        pkgen = PrimaryKeyGenerator()
        session = mock.MagicMock()
        expected = PrimaryKey(table_name="PrimaryKey", current_id=1)

        good_result = mock.MagicMock()
        good_result.scalars.return_value.first.return_value = expected

        calls = {"n": 0}

        def _flaky_execute(*args: Any, **kwargs: Any) -> Any:
            calls["n"] += 1
            if calls["n"] == 1:
                raise exc.OperationalError("stmt", {}, Exception("locked"))
            return good_result

        session.execute.side_effect = _flaky_execute

        with mock.patch("sapp.db_support.time.sleep"):
            result = pkgen._lock_pk_with_retries(session, PrimaryKey)

        self.assertIs(result, expected)
        self.assertEqual(calls["n"], 2)
        session.rollback.assert_called_once()
