# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.


"""
This file defines the underlying db used by SAPP library.
"""

import logging
import os
import sqlite3
from contextlib import contextmanager
from typing import Any, Iterator, Optional, Type
from urllib.parse import quote

import sqlalchemy
from sqlalchemy import event, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import AssertionPool, Pool

from . import errors
from .decorators import retryable

LOG: logging.Logger = logging.getLogger("sapp")

SQLITE_BUSY_TIMEOUT_MS = 30_000


class DBType(sqlalchemy.Enum):
    XDB = "xdb"  # not yet implemented
    SQLITE = "sqlite"
    MEMORY = "memory"


class DB:
    """Interact with the database type requested"""

    """File-based DB when using SQLITE"""
    DEFAULT_DB_FILE = "sapp.db"

    def __init__(
        self,
        dbtype: str,
        dbname: Optional[str] = None,
        debug: bool = False,
        read_only: bool = False,
        assertions: bool = False,
    ) -> None:
        self.dbtype = dbtype
        self.dbname: str = dbname or self.DEFAULT_DB_FILE
        self.debug = debug
        self.read_only = read_only
        self.assertions = assertions
        self.engine: Engine

        self.poolclass: Optional[Type[Pool]] = AssertionPool if assertions else None

        if dbtype == DBType.MEMORY:
            self.engine = sqlalchemy.create_engine(
                sqlalchemy.engine.url.URL.create("sqlite", database=":memory:"),
                echo=debug,
                poolclass=self.poolclass,
            )
        elif dbtype == DBType.SQLITE:
            if read_only:
                db_uri = (
                    f"file:{quote(os.path.abspath(self.dbname), safe='/:')}?mode=ro"
                )
                self.engine = sqlalchemy.create_engine(
                    "sqlite://",
                    creator=lambda uri=db_uri: sqlite3.connect(uri, uri=True),
                    echo=debug,
                    poolclass=self.poolclass,
                )
            else:
                self.engine = sqlalchemy.create_engine(
                    sqlalchemy.engine.url.URL.create("sqlite", database=self.dbname),
                    echo=debug,
                    poolclass=self.poolclass,
                )
            self._configure_sqlite_engine(read_only)
        elif dbtype == DBType.XDB:
            self._create_xdb_engine()
        else:
            raise errors.AIException(f"Invalid db type: {dbtype}")

        self._session_factory: sessionmaker = sessionmaker(bind=self.engine)

    def _configure_sqlite_engine(self, read_only: bool) -> None:
        def _on_connect(dbapi_connection: Any, connection_record: Any) -> None:
            cursor = dbapi_connection.cursor()
            try:
                cursor.execute(f"PRAGMA busy_timeout = {SQLITE_BUSY_TIMEOUT_MS}")
                if read_only:
                    cursor.execute("PRAGMA query_only = ON")
                else:
                    cursor.execute("PRAGMA journal_mode = WAL")
            finally:
                cursor.close()

        event.listen(self.engine, "connect", _on_connect)

    def is_local_only(self) -> bool:
        return self.dbtype == DBType.MEMORY or self.dbtype == DBType.SQLITE

    def _create_xdb_engine(self) -> None:
        raise NotImplementedError

    @contextmanager
    def make_session(self, *args: Any, **kwargs: Any) -> Iterator[Session]:
        session = self.make_session_object(*args, **kwargs)
        try:
            yield session
        finally:
            self.close_session(session)

    @retryable(num_tries=2, retryable_exs=[OperationalError])
    def make_session_object(self, *args: Any, **kwargs: Any) -> Session:
        session = self._session_factory(*args, **kwargs)
        try:
            ping_db(session)
            if self.dbtype == DBType.XDB:
                # Make sure SQL doesn't quit on us after 10s. Sometimes merging
                # data takes longer.
                session.execute(
                    text("SET SESSION wait_timeout = :timeout"), {"timeout": 60}
                )
        except Exception:
            session.close()
            raise

        return session

    @retryable(num_tries=2, retryable_exs=[OperationalError])
    def close_session(self, session: Session) -> None:
        session.close()


def ping_db(session: Session) -> None:
    session.execute(text("SELECT 1"))
