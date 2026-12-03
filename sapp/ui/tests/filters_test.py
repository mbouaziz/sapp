# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

import json
from unittest import TestCase

from flask import Flask

from ...db import DB, DBType
from ...filter import StoredFilter
from ...models import create as create_models
from ..filters import ServeExportFilter


class ServeExportFilterTest(TestCase):
    def setUp(self) -> None:
        self.db = DB(DBType.MEMORY)
        create_models(self.db)

    def test_export_filter_serves_json_with_nosniff(self) -> None:
        xss_payload = "<script>alert(1)</script>"
        stored_filter = StoredFilter(
            name="xss-test",
            description=xss_payload,
            paths=[xss_payload],
            codes=[5005],
        )
        with self.db.make_session() as session:
            session.add(stored_filter.to_record())
            session.commit()

            app = Flask(__name__)
            app.add_url_rule(
                "/export_filter/<string:filter_name>",
                view_func=ServeExportFilter.as_view(
                    "filter_export_view", session=session
                ),
            )
            client = app.test_client()
            response = client.get("/export_filter/xss-test")

            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.mimetype, "application/json")
            self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")
            parsed = json.loads(response.get_data(as_text=True))
            self.assertEqual(parsed["name"], "xss-test")
            self.assertEqual(parsed["description"], xss_payload)
            self.assertEqual(parsed["paths"], [xss_payload])
            self.assertEqual(parsed["codes"], [5005])

    def test_export_filter_missing_returns_404(self) -> None:
        with self.db.make_session() as session:
            view = ServeExportFilter(session=session)
            response = view.dispatch_request(filter_name="does-not-exist")
            self.assertEqual(response.status_code, 404)
            self.assertEqual(response.mimetype, "text/plain")
            self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")
