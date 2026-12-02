# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

import os
import tempfile
from pathlib import Path
from unittest import mock, TestCase

from ...db import DB, DBType
from .. import server


class ServerTest(TestCase):
    def setUp(self) -> None:
        self._orig_static_folder = server.application.static_folder
        self._orig_session = server.session
        self._tempdir = tempfile.TemporaryDirectory()
        self.static_dir = Path(self._tempdir.name) / "static"
        self.static_dir.mkdir()
        (self.static_dir / "index.html").write_text("<html>index</html>")
        (self.static_dir / "app.js").write_text("console.log('ok');")
        (self.static_dir / "subdir").mkdir()
        (Path(self._tempdir.name) / "secret.txt").write_text("secret")
        server.application.static_folder = str(self.static_dir)

    def tearDown(self) -> None:
        server.application.static_folder = self._orig_static_folder
        server.session = self._orig_session
        self._tempdir.cleanup()

    def test_malformed_ipv6_host_rejected_with_403(self) -> None:
        client = server.application.test_client()
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SAPP_AUTH_TOKEN", None)
            os.environ.pop("SAPP_SERVER_HOST", None)
            resp = client.get("/", headers={"Host": "[invalid"})
            self.assertEqual(resp.status_code, 403)

    def test_serve_static_file_and_containment(self) -> None:
        client = server.application.test_client()
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SAPP_AUTH_TOKEN", None)
            os.environ.pop("SAPP_SERVER_HOST", None)

            resp = client.get("/app.js", headers={"Host": "localhost:13337"})
            self.assertEqual(resp.status_code, 200)
            self.assertIn(b"console.log", resp.data)

            # Directory inside static_folder falls back to index.html.
            resp_dir = client.get("/subdir", headers={"Host": "localhost:13337"})
            self.assertEqual(resp_dir.status_code, 200)
            self.assertIn(b"<html>index</html>", resp_dir.data)

            # Traversal path outside static_folder falls back to index.html
            # rather than leaking file existence or returning secret content.
            resp_trav = client.get(
                "/..%2Fsecret.txt", headers={"Host": "localhost:13337"}
            )
            self.assertEqual(resp_trav.status_code, 200)
            self.assertNotIn(b"secret", resp_trav.data)
            self.assertIn(b"<html>index</html>", resp_trav.data)

    def test_start_server_binds_module_session_and_teardown_removes_it(self) -> None:
        db_path = os.path.join(self._tempdir.name, "test.db")
        database = DB(DBType.SQLITE, db_path)

        with (
            mock.patch.object(server.application, "add_url_rule"),
            mock.patch.object(server.application, "run") as mock_run,
            mock.patch.object(server, "CORS") as mock_cors,
            mock.patch.dict(os.environ, {"HOST": "0.0.0.0"}, clear=False),
        ):
            os.environ.pop("SAPP_SERVER_HOST", None)
            server.start_server(
                database=database,
                debug=True,
                static_resources=str(self.static_dir),
                source_directory=self._tempdir.name,
                editor_schema=None,
            )

            # Module-level session must be bound so teardown_request can clean it up.
            self.assertIsNotNone(server.session)
            mock_cors.assert_called_once()
            # HOST env var must not overwrite the validated loopback bind host.
            mock_run.assert_called_once()
            _, kwargs = mock_run.call_args
            self.assertEqual(kwargs["host"], "localhost")
            self.assertTrue(kwargs["debug"])

        # Verify request teardown invokes session.remove().
        mock_scoped = mock.MagicMock()
        server.session = mock_scoped
        client = server.application.test_client()
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SAPP_AUTH_TOKEN", None)
            os.environ.pop("SAPP_SERVER_HOST", None)
            client.get("/", headers={"Host": "localhost:13337"})
        mock_scoped.remove.assert_called_once()
