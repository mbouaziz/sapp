# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

import json
from unittest import TestCase

from flask import Flask

from ...db import DB, DBType
from ...filter import Filter as FilterModel, FilterValidationException
from ...models import create as create_models
from ...tests.fake_object_generator import FakeObjectGenerator
from ..filters import (
    Filter as GraphQLFilter,
    MAX_FILTER_JSON_BYTES,
    save_filter,
    ServeExportFilter,
)
from ..issues import Instance, update_status
from ..schema import create_filter_from_query


class GraphQLValidationTest(TestCase):
    def setUp(self) -> None:
        self.db = DB(DBType.MEMORY)
        create_models(self.db)
        fakes = FakeObjectGenerator()
        run = fakes.run()
        issue = fakes.issue(code=5001, callable="app.fn")
        fakes.instance(
            issue_id=issue.id,
            callable="app.fn",
            min_trace_length_to_sources=0,
            min_trace_length_to_sinks=0,
        )
        fakes.save_all(self.db)
        with self.db.make_session() as session:
            session.add(run)
            session.commit()

    def test_export_filter_returns_404_when_missing(self) -> None:
        app = Flask(__name__)
        with self.db.make_session() as session:
            app.add_url_rule(
                "/export_filter/<string:filter_name>",
                view_func=ServeExportFilter.as_view(
                    "filter_export_view", session=session
                ),
            )
            client = app.test_client()
            resp = client.get("/export_filter/does_not_exist")
            self.assertEqual(resp.status_code, 404)
            self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")

    def test_save_filter_validates_json_and_size(self) -> None:
        with self.db.make_session() as session:
            for bad_json in (
                None,
                "",
                "{not json",
                "[1, 2, 3]",
                json.dumps({"unknown_key": [1]}),
                json.dumps({"paths": ["x" * (MAX_FILTER_JSON_BYTES + 10)]}),
            ):
                with self.assertRaises(FilterValidationException, msg=repr(bad_json)):
                    save_filter(
                        session,
                        GraphQLFilter(name="bad", description="", json=bad_json),
                    )

            save_filter(
                session,
                GraphQLFilter(
                    name="good",
                    description="desc",
                    json=json.dumps({"codes": [5001]}),
                ),
            )

    def test_update_status_rejects_invalid_status_with_value_error(self) -> None:
        with self.db.make_session() as session:
            with self.assertRaises(ValueError):
                update_status(session, "1", "not_a_real_status")

    def test_where_filter_handles_empty_matches_value(self) -> None:
        with self.db.make_session() as session:
            filt = FilterModel(
                codes=[5001],
                callables={"operation": "matches", "value": []},
                source_names={"operation": "matches", "value": []},
                source_kinds={"operation": "matches", "value": []},
                sink_names={"operation": "matches", "value": []},
                sink_kinds={"operation": "matches", "value": []},
            )
            results = Instance(session).where_filter(filt).get()
            self.assertEqual(len(results), 1)

    def test_create_filter_from_query_preserves_zero_max_trace_length(self) -> None:
        filt = create_filter_from_query(
            codes=[5001],
            paths=["%"],
            callables=None,
            statuses=["%"],
            source_names=None,
            source_kinds=None,
            sink_names=None,
            sink_kinds=None,
            features=None,
            min_trace_length_to_sinks=0,
            max_trace_length_to_sinks=0,
            min_trace_length_to_sources=0,
            max_trace_length_to_sources=0,
            is_new_issue=None,
        )
        self.assertEqual(filt.traceLengthFromSources, [0, 0])
        self.assertEqual(filt.traceLengthToSinks, [0, 0])
