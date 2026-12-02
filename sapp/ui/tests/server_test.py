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


class ServerAuthAndHostTest(TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        (Path(self._tmp.name) / "index.html").write_text("ok")
        self._orig_static_folder = server.application.static_folder
        self._orig_debug = server.application.debug
        server.application.static_folder = self._tmp.name
        server.application.debug = False
        self.client = server.application.test_client()

    def tearDown(self) -> None:
        server.application.static_folder = self._orig_static_folder
        server.application.debug = self._orig_debug
        self._tmp.cleanup()

    def test_auth_unset_allows_request_and_sets_nosniff(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SAPP_AUTH_TOKEN", None)
            os.environ.pop("SAPP_SERVER_HOST", None)
            with self.client.get("/") as response:
                self.assertEqual(response.status_code, 200)
                self.assertEqual(
                    response.headers.get("X-Content-Type-Options"), "nosniff"
                )

    def test_auth_token_enforced(self) -> None:
        with mock.patch.dict(os.environ, {"SAPP_AUTH_TOKEN": "s3cr3t"}, clear=False):
            os.environ.pop("SAPP_SERVER_HOST", None)

            with self.client.get("/") as missing:
                self.assertEqual(missing.status_code, 401)
                self.assertEqual(
                    missing.headers.get("X-Content-Type-Options"), "nosniff"
                )

            with self.client.get(
                "/", headers={"Authorization": "Bearer wrong"}
            ) as wrong:
                self.assertEqual(wrong.status_code, 401)

            with self.client.get(
                "/", headers={"Authorization": "Basic s3cr3t"}
            ) as bad_scheme:
                self.assertEqual(bad_scheme.status_code, 401)

            with self.client.get(
                "/", headers={"Authorization": "Bearer s3cr3t"}
            ) as valid:
                self.assertEqual(valid.status_code, 200)
                self.assertEqual(valid.headers.get("X-Content-Type-Options"), "nosniff")

    def test_options_cors_preflight_in_debug_mode(self) -> None:
        with mock.patch.dict(os.environ, {"SAPP_AUTH_TOKEN": "s3cr3t"}, clear=False):
            os.environ.pop("SAPP_SERVER_HOST", None)

            server.application.debug = False
            with self.client.options("/") as prod_options:
                self.assertEqual(prod_options.status_code, 401)

            server.application.debug = True
            with self.client.options("/") as debug_options:
                self.assertEqual(debug_options.status_code, 200)

            with self.client.options(
                "/", headers={"Host": "evil.example"}
            ) as bad_host_options:
                self.assertEqual(bad_host_options.status_code, 403)

    def test_loopback_host_header_allowed(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SAPP_AUTH_TOKEN", None)
            os.environ.pop("SAPP_SERVER_HOST", None)
            for host in (
                "localhost",
                "localhost:13337",
                "LOCALHOST:13337",
                "127.0.0.1",
                "127.0.0.1:13337",
                "[::1]",
                "[::1]:13337",
            ):
                with self.subTest(host=host):
                    with self.client.get("/", headers={"Host": host}) as response:
                        self.assertEqual(response.status_code, 200)

    def test_loopback_host_header_rejected(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SAPP_AUTH_TOKEN", None)
            os.environ.pop("SAPP_SERVER_HOST", None)
            for host in (
                "evil.example",
                "evil.example:13337",
                "localhost.evil.example",
                "[invalid",
                "[]",
                "[::1]junk",
                "[::1]:abc",
                "localhost:abc",
                "localhost:13337:extra",
                "",
            ):
                with self.subTest(host=host):
                    with self.client.get("/", headers={"Host": host}) as response:
                        self.assertEqual(response.status_code, 403)
                        self.assertEqual(
                            response.headers.get("X-Content-Type-Options"), "nosniff"
                        )

    def test_non_loopback_bind_allows_external_host(self) -> None:
        with mock.patch.dict(
            os.environ,
            {"SAPP_SERVER_HOST": "0.0.0.0", "SAPP_AUTH_TOKEN": "s3cr3t"},
            clear=False,
        ):
            with self.client.get("/", headers={"Host": "sapp.example.com"}) as unauth:
                self.assertEqual(unauth.status_code, 401)

            with self.client.get(
                "/",
                headers={
                    "Host": "sapp.example.com",
                    "Authorization": "Bearer s3cr3t",
                },
            ) as authed:
                self.assertEqual(authed.status_code, 200)

    def test_bind_host_and_is_loopback_ipv6_brackets(self) -> None:
        with mock.patch.dict(os.environ, {"SAPP_SERVER_HOST": "[::1]"}, clear=False):
            self.assertEqual(server.bind_host(), "::1")
            self.assertTrue(server._is_loopback(server.bind_host()))
        self.assertTrue(server._is_loopback("[::1]"))
        self.assertTrue(server._is_loopback("LOCALHOST"))
        self.assertFalse(server._is_loopback("0.0.0.0"))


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
