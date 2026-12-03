# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

from unittest import TestCase
from unittest.mock import patch

from ...db import DB, DBType
from ...models import create as create_models, IssueStatus, SharedTextKind
from ...tests.fake_object_generator import FakeObjectGenerator
from .. import typeahead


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
