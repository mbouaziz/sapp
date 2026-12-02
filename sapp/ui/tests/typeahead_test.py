# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

from typing import Any, List
from unittest import TestCase
from unittest.mock import patch

from sqlalchemy import event

from ...db import DB, DBType
from ...models import (
    create as create_models,
    IssueInstanceSharedTextAssoc,
    IssueStatus,
    SharedTextKind,
)
from ...tests.fake_object_generator import FakeObjectGenerator
from .. import typeahead
from ..schema import schema


class TypeaheadLimitTest(TestCase):
    def setUp(self) -> None:
        self.db = DB(DBType.MEMORY)
        create_models(self.db)
        fakes = FakeObjectGenerator()
        fakes.run()

        statuses = list(IssueStatus)
        for i in range(5):
            issue = fakes.issue(
                code=5000 + i,
                status=statuses[i % len(statuses)].name,
                callable=f"module.fn_{i}",
            )
            fakes.instance(
                issue_id=issue.id,
                callable=f"module.fn_{i}",
                filename=f"path/file_{i}.py",
            )
            fakes.shared_text(f"feature_{i}", SharedTextKind.feature)
            fakes.shared_text(f"source_name_{i}", SharedTextKind.source_detail)
            fakes.shared_text(f"source_kind_{i}", SharedTextKind.source)
            fakes.shared_text(f"sink_name_{i}", SharedTextKind.sink_detail)
            fakes.shared_text(f"sink_kind_{i}", SharedTextKind.sink)

        fakes.save_all(self.db)

    def test_all_resolvers_respect_typeahead_limit(self) -> None:
        resolvers = [
            typeahead.all_codes,
            typeahead.all_paths,
            typeahead.all_source_names,
            typeahead.all_source_kinds,
            typeahead.all_sink_names,
            typeahead.all_sink_kinds,
            typeahead.all_statuses,
            typeahead.all_callables,
            typeahead.all_features,
        ]
        with self.db.make_session() as session:
            for resolver in resolvers:
                with self.subTest(resolver=resolver.__name__):
                    uncapped = resolver(session)
                    self.assertEqual(len(uncapped), 5)

                    with patch.object(typeahead, "TYPEAHEAD_LIMIT", 2):
                        capped = resolver(session)
                    self.assertEqual(len(capped), 2)


class TypeaheadTest(TestCase):
    def setUp(self) -> None:
        self.db = DB(DBType.MEMORY)
        create_models(self.db)
        fakes = FakeObjectGenerator()
        run = fakes.run()
        issue = fakes.issue(code=5001, status="valid_bug", callable="app.fn")
        inst = fakes.instance(issue_id=issue.id, callable="app.fn", filename="app.py")
        src_detail = fakes.source_detail("req.GET")
        src_kind = fakes.source("UserControlled")
        sink_detail = fakes.sink_detail("os.system")
        sink_kind = fakes.sink("RCE")
        feature = fakes.feature("via:foo")
        fakes.save_all(self.db)
        with self.db.make_session() as session:
            session.add(run)
            for st in (src_detail, src_kind, sink_detail, sink_kind, feature):
                session.add(
                    IssueInstanceSharedTextAssoc(
                        shared_text_id=st.id, issue_instance_id=inst.id
                    )
                )
            session.commit()

    def test_graphql_typeahead_resolvers_return_populated_values(self) -> None:
        query = """{
            codes { edges { node { code } } }
            paths { edges { node { path } } }
            callables { edges { node { callable } } }
            source_names { edges { node { source_name } } }
            source_kinds { edges { node { source_kind } } }
            sink_names { edges { node { sink_name } } }
            sink_kinds { edges { node { sink_kind } } }
            statuses { edges { node { status } } }
            features { edges { node { feature } } }
        }"""
        with self.db.make_session() as session:
            result: Any = schema.execute(query, context={"session": session})
        self.assertIsNone(result.errors)
        data = result.data
        assert data is not None
        self.assertEqual(data["codes"]["edges"], [{"node": {"code": 5001}}])
        self.assertEqual(data["paths"]["edges"], [{"node": {"path": "app.py"}}])
        self.assertEqual(data["callables"]["edges"], [{"node": {"callable": "app.fn"}}])
        self.assertEqual(
            data["source_names"]["edges"], [{"node": {"source_name": "req.GET"}}]
        )
        self.assertEqual(
            data["source_kinds"]["edges"],
            [{"node": {"source_kind": "UserControlled"}}],
        )
        self.assertEqual(
            data["sink_names"]["edges"], [{"node": {"sink_name": "os.system"}}]
        )
        self.assertEqual(data["sink_kinds"]["edges"], [{"node": {"sink_kind": "RCE"}}])
        self.assertEqual(
            data["statuses"]["edges"],
            [{"node": {"status": "IssueStatus.valid_bug"}}],
        )
        self.assertEqual(data["features"]["edges"], [{"node": {"feature": "via:foo"}}])

    def test_source_and_sink_typeahead_do_not_cross_join_issue_instances(self) -> None:
        executed_sql: List[str] = []

        def _capture_sql(
            conn: Any,
            cursor: Any,
            statement: str,
            parameters: Any,
            context: Any,
            executemany: bool,
        ) -> None:
            executed_sql.append(statement.lower())

        event.listen(self.db.engine, "before_cursor_execute", _capture_sql)
        try:
            with self.db.make_session() as session:
                typeahead.all_source_names(session)
                typeahead.all_source_kinds(session)
                typeahead.all_sink_names(session)
                typeahead.all_sink_kinds(session)
                typeahead.all_features(session)
        finally:
            event.remove(self.db.engine, "before_cursor_execute", _capture_sql)

        for sql in executed_sql:
            self.assertNotIn("issue_instances", sql)
