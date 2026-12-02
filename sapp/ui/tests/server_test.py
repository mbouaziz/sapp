# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.


import os
import tempfile
from pathlib import Path
from unittest import mock, TestCase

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
