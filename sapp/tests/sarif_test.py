# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

import json
from unittest import TestCase

from ..db import DB, DBType
from ..models import create as create_models, SourceLocation, WarningMessage
from ..sarif import SARIF, SARIFEncoder
from ..tests.fake_object_generator import FakeObjectGenerator
from ..ui.issues import Instance
from ..ui.trace import TraceFrameQueryResult


class SARIFTest(TestCase):
    def setUp(self) -> None:
        self.db = DB(DBType.MEMORY)
        create_models(self.db)
        self.fakes = FakeObjectGenerator()
        run = self.fakes.run()

        issue1 = self.fakes.issue(code=5001, callable="pkg.a")
        inst1 = self.fakes.instance(
            issue_id=issue1.id,
            callable="pkg.a",
            filename="dir with space/a#1?b.py",
        )
        inst1.location = SourceLocation(0, 0, -1)
        issue2 = self.fakes.issue(code=5002, callable="pkg.b")
        inst2 = self.fakes.instance(
            issue_id=issue2.id,
            callable="pkg.b",
            filename="src\\mod.py",
        )
        inst2.location = SourceLocation(10, 5, 8)
        self.fakes.save_all(self.db)

        with self.db.make_session() as session:
            session.add(run)
            session.add(WarningMessage(code=5001, message="SQL injection"))
            session.add(WarningMessage(code=5002, message="XSS"))
            session.commit()

    def test_sarif_spec_valid_regions_uris_rules_and_ordering(self) -> None:
        with self.db.make_session() as session:
            issues = set(Instance(session).get())
            sarif = SARIF("pysa", session, issues)
            parsed = json.loads(sarif.to_json())

        run_obj = parsed["runs"][0]
        rules = {r["id"]: r for r in run_obj["tool"]["driver"]["rules"]}
        self.assertEqual(rules["5001"]["shortDescription"]["text"], "SQL injection")

        results = run_obj["results"]
        self.assertEqual([r["ruleId"] for r in results], ["5001", "5002"])

        # Issue 1 has synthetic (0, 0, -1) location: region must be omitted (not 0/-1),
        # and URI must be percent-encoded.
        loc1 = results[0]["locations"][0]["physicalLocation"]
        self.assertEqual(
            loc1["artifactLocation"]["uri"], "dir%20with%20space/a%231%3Fb.py"
        )
        self.assertNotIn("region", loc1)

        # Issue 2 has valid location and backslashes normalized to '/'.
        loc2 = results[1]["locations"][0]["physicalLocation"]
        self.assertEqual(loc2["artifactLocation"]["uri"], "src/mod.py")
        self.assertEqual(
            loc2["region"], {"startLine": 10, "startColumn": 5, "endColumn": 9}
        )

    def test_missing_trace_frame_omits_physical_location_instead_of_null_uri(
        self,
    ) -> None:
        with self.db.make_session() as session:
            sarif = SARIF("pysa", session, set())
            missing_frame = TraceFrameQueryResult(
                id=self.fakes.run().id,
                caller="",
                caller_port="",
                callee="pkg.fn",
                callee_port="sink",
                filename=None,
                callee_location=None,
            )
            loc = sarif._sarif_codeflow_location_from_trace_tuple(missing_frame)
            self.assertNotIn("physicalLocation", loc["location"])

    def test_sarif_encoder_delegates_unknown_types(self) -> None:
        with self.assertRaises(TypeError):
            json.dumps(object(), cls=SARIFEncoder)
