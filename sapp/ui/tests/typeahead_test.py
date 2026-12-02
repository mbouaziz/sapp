# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

from typing import Any, List
from unittest import TestCase

from sqlalchemy import event

from ...db import DB, DBType
from ...models import create as create_models, IssueInstanceSharedTextAssoc
from ...tests.fake_object_generator import FakeObjectGenerator
from .. import typeahead
from ..schema import schema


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
