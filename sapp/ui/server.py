# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# This source code is licensed under the MIT license found in the
# LICENSE file in the root directory of this source tree.


import hmac
import logging
import os
from pathlib import Path
from threading import get_ident
from typing import Any, Optional

import sqlalchemy
from flask import Flask, request, send_from_directory
from flask.wrappers import Response
from flask_cors import CORS
from flask_graphql import GraphQLView
from pyre_extensions import none_throws
from sqlalchemy.orm import scoped_session, sessionmaker

from .. import models
from ..db import DB
from .filters import ServeExportFilter
from .schema import schema

logging.basicConfig(
    format="%(asctime)s [%(levelname)s] %(message)s", level=logging.DEBUG
)
LOG: logging.Logger = logging.getLogger(__name__)


application = Flask(
    __name__, static_folder=os.path.join(os.path.dirname(__file__), "frontend", "build")
)

session: Optional[Any] = None

# Host names accepted in the Host header when the server is bound to a
# loopback address; anything else is rejected to blunt DNS-rebinding attacks
# (a malicious web page rebinding its origin to localhost:13337).
LOCAL_HOSTNAMES = {"localhost", "127.0.0.1", "::1"}

# Allowed Content-Type mimetypes for POST /graphql. Requiring a non-simple
# Content-Type forces browsers to send a CORS preflight and prevents cross-site
# form-POST CSRF against GraphQL mutations.
GRAPHQL_POST_MIMETYPES = frozenset({"application/json", "application/graphql"})

# Compatible with the React/Ant Design v5 + CodeMirror 5 bundle (no inline
# scripts or eval; style-src 'unsafe-inline' is required by AntD cssinjs and
# CodeMirror inline positioning; img-src data: is used by CodeMirror drag).
CONTENT_SECURITY_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'; "
    "form-action 'self'"
)


def bind_host() -> str:
    """Address the server listens on. SAPP_SERVER_HOST overrides the default
    localhost bind for hosted deployments (put auth in front when you do:
    set SAPP_AUTH_TOKEN)."""
    host = (os.environ.get("SAPP_SERVER_HOST") or "localhost").strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    return host or "localhost"


def _is_loopback(host: str) -> bool:
    normalized = host.strip().lower()
    if normalized.startswith("[") and normalized.endswith("]"):
        normalized = normalized[1:-1]
    return normalized in LOCAL_HOSTNAMES


def _extract_hostname(host_header: str) -> Optional[str]:
    """Extract the hostname from an HTTP Host header, or return None if malformed."""
    if not host_header:
        return None
    if host_header.startswith("["):  # IPv6 literal, e.g. [::1]:13337
        end = host_header.find("]")
        if end == -1:
            return None
        rest = host_header[end + 1 :]
        if rest and not (
            rest.startswith(":") and rest[1:].isascii() and rest[1:].isdigit()
        ):
            return None
        return host_header[1:end]
    if ":" in host_header:
        name, _, port = host_header.partition(":")
        if not (port.isascii() and port.isdigit()):
            return None
        return name
    return host_header


@application.before_request
def _enforce_auth_and_host() -> Optional[Response]:
    # Optional bearer auth: when SAPP_AUTH_TOKEN is set, every request must
    # carry it. Comparison is constant-time. Unset means open (previous
    # behavior, fine for a localhost-only tool). In --debug mode, allow CORS
    # preflight OPTIONS requests through (browsers omit Authorization on
    # preflight); the Host check below still applies.
    token = os.environ.get("SAPP_AUTH_TOKEN")
    if token and not (application.debug and request.method == "OPTIONS"):
        authorization = request.headers.get("Authorization", "")
        if not hmac.compare_digest(authorization, "Bearer " + token):
            return Response("Unauthorized", status=401)
    if _is_loopback(bind_host()):
        raw_host = request.headers.get("Host", "")
        host = _extract_hostname(raw_host)
        if host is None or host.lower() not in LOCAL_HOSTNAMES:
            LOG.warning("Rejected request with non-local Host header: %r", raw_host)
            return Response("Bad Host header", status=403)
    if (
        request.path == "/graphql"
        and request.method == "POST"
        and request.mimetype not in GRAPHQL_POST_MIMETYPES
    ):
        LOG.warning(
            f"Rejected POST /graphql with unsupported Content-Type: {request.mimetype!r}"
        )
        return Response("Unsupported Media Type", status=415)
    return None


@application.after_request
def _security_headers(response: Response) -> Response:
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    # Skip strict script-src on GraphiQL HTML in debug mode (uses CDN/inline).
    if not (
        application.debug
        and request.path == "/graphql"
        and response.mimetype == "text/html"
    ):
        response.headers.setdefault("Content-Security-Policy", CONTENT_SECURITY_POLICY)
    return response


@application.teardown_request
def shutdown_session(exception: Optional[BaseException] = None) -> None:
    if session is not None:
        session.remove()


@application.route("/", defaults={"path": ""})
@application.route("/<path:path>")
def serve(path: str) -> Response:
    LOG.info(f"Serving `{path}`...")
    static_folder = none_throws(application.static_folder)
    if path != "":
        static_root = Path(static_folder).resolve()
        candidate = (static_root / path).resolve()
        try:
            candidate.relative_to(static_root)
        except ValueError:
            candidate = None
        if candidate is not None and candidate.is_file():
            LOG.info("Found static resource.")
            return send_from_directory(static_folder, path)
    LOG.info("Resource not found. Falling back to `index.html`")
    return send_from_directory(static_folder, "index.html")


def start_server(
    database: DB,
    debug: bool,
    static_resources: Optional[str],
    source_directory: str,
    editor_schema: Optional[str],
) -> None:
    global session
    # Check SAPP_SERVER_HOST before creating tables, registering routes, or
    # starting the Werkzeug interactive debugger (keeps --debug restricted to
    # loopback even when SAPP_SERVER_HOST configures the bind address).
    host = bind_host()
    if debug and not _is_loopback(host):
        raise ValueError(
            "--debug enables the Werkzeug interactive debugger and is only "
            f"allowed on a loopback bind, refusing to start on {host!r}"
        )
    engine = sqlalchemy.create_engine(
        sqlalchemy.engine.url.URL.create("sqlite", database=database.dbname),
        echo=False,
        poolclass=None,
    )
    session = scoped_session(
        sessionmaker(bind=engine),
        scopefunc=get_ident,
    )
    models.Base.query = session.query_property()
    # We have additional tables for the UI that need to be created.
    models.create(database)

    application.add_url_rule(
        "/graphql",
        view_func=GraphQLView.as_view(
            "graphql",
            schema=schema,
            graphiql=debug,
            get_context=lambda: {
                "session": session,
                "source_directory": os.path.expanduser(source_directory),
                "editor_schema": editor_schema,
            },
        ),
    )
    application.add_url_rule(
        "/export_filter/<string:filter_name>",
        view_func=ServeExportFilter.as_view("filter_export_view", session=session),
    )
    default_backend_port = int(os.environ.get("SAPP_SERVER_PORT") or 13337)
    if static_resources:
        application.static_folder = static_resources
    if debug:
        default_frontend_port = os.environ.get("PORT") or 3000
        frontend_host = os.environ.get("HOST") or "localhost"
        CORS(
            application,
            resources={
                r"/graphql": {
                    "origins": "http://{hostname}:{port}".format(
                        hostname=frontend_host, port=default_frontend_port
                    )
                }
            },
        )
    LOG.info(
        f"SAPP UI on http://{host}:{default_backend_port} "
        f"(auth: {'token' if os.environ.get('SAPP_AUTH_TOKEN') else 'off'})"
    )
    application.run(debug=debug, host=host, port=default_backend_port)
