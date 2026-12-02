# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

from typing import Any, List
from unittest import mock, TestCase

from sqlalchemy import event

from ...db import DB, DBType
from ...models import (
    create as create_models,
    IssueInstanceSharedTextAssoc,
    IssueInstanceTraceFrameAssoc,
    TraceFrameLeafAssoc,
)
from ...tests.fake_object_generator import FakeObjectGenerator
from .. import issues as issues_module
from ..schema import schema


class GraphQLPerfAndTraceTest(TestCase):
    def setUp(self) -> None:
        self.db = DB(DBType.MEMORY)
        create_models(self.db)
        self.fakes = FakeObjectGenerator()

    def test_next_trace_frames_returns_nodes_and_respects_older_run(self) -> None:
        run1 = self.fakes.run()
        issue1 = self.fakes.issue(code=5001, callable="app.a")
        inst1 = self.fakes.instance(
            issue_id=issue1.id, callable="app.a", filename="a.py", run_id=run1.id
        )
        sink = self.fakes.sink("RCE")
        f1 = self.fakes.precondition(
            caller="app.a",
            caller_port="root",
            callee="app.b",
            callee_port="p1",
            filename="a.py",
            run_id=run1.id,
        )
        f2 = self.fakes.precondition(
            caller="app.b",
            caller_port="p1",
            callee="leaf",
            callee_port="sink",
            filename="b_run1.py",
            run_id=run1.id,
        )
        # Add a newer run (run2) with NO matching frames so that falling back to
        # run.latest(session) would return empty results.
        run2 = self.fakes.run()
        self.fakes.save_all(self.db)

        with self.db.make_session() as session:
            session.add(run1)
            session.add(run2)
            session.add(
                IssueInstanceSharedTextAssoc(
                    shared_text_id=sink.id, issue_instance_id=inst1.id
                )
            )
            session.add(
                IssueInstanceTraceFrameAssoc(
                    trace_frame_id=f1.id, issue_instance_id=inst1.id
                )
            )
            session.add(
                TraceFrameLeafAssoc(
                    trace_frame_id=f1.id, leaf_id=sink.id, trace_length=1
                )
            )
            session.add(
                TraceFrameLeafAssoc(
                    trace_frame_id=f2.id, leaf_id=sink.id, trace_length=0
                )
            )
            session.commit()

            query = f"""{{
                next_trace_frames(
                    issue_instance_id: {int(inst1.id)},
                    frame_id: {int(f1.id)},
                    kind: "precondition"
                ) {{
                    edges {{
                        node {{
                            frame_id
                            caller
                            callee
                            filename
                        }}
                    }}
                }}
            }}"""
            result: Any = schema.execute(query, context_value={"session": session})

        self.assertIsNone(result.errors)
        edges = result.data["next_trace_frames"]["edges"]
        self.assertEqual(len(edges), 1)
        self.assertEqual(edges[0]["node"]["caller"], "app.b")
        self.assertEqual(edges[0]["node"]["filename"], "b_run1.py")

    def test_get_leaves_uses_single_query_without_full_table_scan(self) -> None:
        run1 = self.fakes.run()
        issue = self.fakes.issue(code=5001, callable="app.a")
        inst = self.fakes.instance(
            issue_id=issue.id, callable="app.a", filename="a.py", run_id=run1.id
        )
        sink = self.fakes.sink("RCE")
        self.fakes.save_all(self.db)
        with self.db.make_session() as session:
            session.add(run1)
            session.add(
                IssueInstanceSharedTextAssoc(
                    shared_text_id=sink.id, issue_instance_id=inst.id
                )
            )
            session.commit()

            queries_run: List[str] = []

            def _capture(
                conn: Any,
                cursor: Any,
                statement: str,
                parameters: Any,
                context: Any,
                executemany: bool,
            ) -> None:
                queries_run.append(statement)

            event.listen(self.db.engine, "before_cursor_execute", _capture)
            try:
                result = issues_module.sinks(session, inst.id)
            finally:
                event.remove(self.db.engine, "before_cursor_execute", _capture)

        self.assertEqual(result, {"RCE"})
        self.assertEqual(len(queries_run), 1)

    def test_similar_issues_caches_run_query_per_request(self) -> None:
        run1 = self.fakes.run()
        for i in range(4):
            issue = self.fakes.issue(code=5001, callable="app.shared")
            self.fakes.instance(
                issue_id=issue.id,
                callable="app.shared",
                filename=f"file_{i}.py",
                run_id=run1.id,
            )
        self.fakes.save_all(self.db)
        with self.db.make_session() as session:
            session.add(run1)
            session.commit()

            query = f"""{{
                issues(run_id: {int(run1.id)}) {{
                    edges {{
                        node {{
                            issue_id
                            similar_issues {{
                                issue_id
                                score
                            }}
                        }}
                    }}
                }}
            }}"""
            orig_get = issues_module.Instance.get
            with mock.patch.object(
                issues_module.Instance, "get", autospec=True, side_effect=orig_get
            ) as mock_get:
                result: Any = schema.execute(query, context_value={"session": session})

        self.assertIsNone(result.errors)
        # 1 call for resolve_issues + 1 cached call for all 4 issues' similar_issues
        # (instead of 1 + 4 = 5 calls).
        self.assertEqual(mock_get.call_count, 2)
        edges = result.data["issues"]["edges"]
        self.assertEqual(len(edges), 4)
        self.assertEqual(len(edges[0]["node"]["similar_issues"]), 3)
