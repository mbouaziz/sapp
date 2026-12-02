# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.


import os
from unittest import mock, TestCase

from ...db import DB, DBType
from .. import server


class ServerDebugGuardTest(TestCase):
    def test_debug_refuses_non_loopback_bind(self) -> None:
        db = DB(DBType.MEMORY)
        for host in ("0.0.0.0", "192.168.1.10", "::"):
            with self.subTest(host=host):
                with mock.patch.dict(os.environ, {"SAPP_SERVER_HOST": host}):
                    with self.assertRaisesRegex(ValueError, "loopback bind"):
                        server.start_server(
                            database=db,
                            debug=True,
                            static_resources=None,
                            source_directory=".",
                            editor_schema=None,
                        )

    def test_debug_allows_loopback_binds_and_enables_graphiql(self) -> None:
        db = DB(DBType.MEMORY)
        for host in ("localhost", "127.0.0.1", "::1", "[::1]", "LOCALHOST"):
            with self.subTest(host=host):
                with (
                    mock.patch.dict(os.environ, {"SAPP_SERVER_HOST": host}),
                    mock.patch.object(server.application, "add_url_rule"),
                    mock.patch.object(server.application, "run") as mock_run,
                    mock.patch.object(server.GraphQLView, "as_view") as mock_gql,
                    mock.patch.object(server.models, "create"),
                    mock.patch.object(server, "CORS"),
                ):
                    server.start_server(
                        database=db,
                        debug=True,
                        static_resources=None,
                        source_directory=".",
                        editor_schema=None,
                    )
                    mock_gql.assert_called_once()
                    self.assertTrue(mock_gql.call_args.kwargs["graphiql"])
                    mock_run.assert_called_once()

    def test_non_debug_allows_non_loopback_and_disables_graphiql(self) -> None:
        db = DB(DBType.MEMORY)
        with (
            mock.patch.dict(os.environ, {"SAPP_SERVER_HOST": "0.0.0.0"}),
            mock.patch.object(server.application, "add_url_rule"),
            mock.patch.object(server.application, "run") as mock_run,
            mock.patch.object(server.GraphQLView, "as_view") as mock_gql,
            mock.patch.object(server.models, "create"),
        ):
            server.start_server(
                database=db,
                debug=False,
                static_resources=None,
                source_directory=".",
                editor_schema=None,
            )
            mock_gql.assert_called_once()
            self.assertFalse(mock_gql.call_args.kwargs["graphiql"])
            mock_run.assert_called_once()
