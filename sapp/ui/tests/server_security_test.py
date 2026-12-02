# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.

import os
import tempfile
from pathlib import Path
from unittest import mock, TestCase

from .. import server


class ServerSecurityTest(TestCase):
    def setUp(self) -> None:
        self._orig_static_folder = server.application.static_folder
        self._tempdir = tempfile.TemporaryDirectory()
        static_dir = Path(self._tempdir.name)
        (static_dir / "index.html").write_text("<html>ok</html>")
        server.application.static_folder = str(static_dir)

    def tearDown(self) -> None:
        server.application.static_folder = self._orig_static_folder
        self._tempdir.cleanup()

    def test_graphql_post_rejects_csrf_content_types(self) -> None:
        client = server.application.test_client()
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SAPP_AUTH_TOKEN", None)
            os.environ.pop("SAPP_SERVER_HOST", None)

            for content_type in (
                "application/x-www-form-urlencoded",
                "multipart/form-data",
                "text/plain",
            ):
                resp = client.post(
                    "/graphql",
                    data="query={runs{edges{node{run_id}}}}",
                    content_type=content_type,
                    headers={"Host": "localhost:13337"},
                )
                self.assertEqual(resp.status_code, 415, msg=content_type)

    def test_graphql_post_allows_json_and_graphql_content_types(self) -> None:
        client = server.application.test_client()
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SAPP_AUTH_TOKEN", None)
            os.environ.pop("SAPP_SERVER_HOST", None)

            for content_type in ("application/json", "application/graphql"):
                resp = client.post(
                    "/graphql",
                    data='{"query": "{ __typename }"}',
                    content_type=content_type,
                    headers={"Host": "localhost:13337"},
                )
                # Not rejected by before_request CSRF guard (405/404 if view
                # isn't registered in unit test, never 415).
                self.assertNotEqual(resp.status_code, 415, msg=content_type)

    def test_security_headers_present_on_responses(self) -> None:
        client = server.application.test_client()
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SAPP_AUTH_TOKEN", None)
            os.environ.pop("SAPP_SERVER_HOST", None)
            with client.get("/", headers={"Host": "localhost:13337"}) as resp:
                self.assertEqual(resp.status_code, 200)
                self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
                self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
                self.assertEqual(resp.headers.get("Referrer-Policy"), "no-referrer")
                csp = resp.headers.get("Content-Security-Policy", "")
                self.assertIn("script-src 'self'", csp)
                self.assertIn("frame-ancestors 'none'", csp)
                self.assertIn("object-src 'none'", csp)
