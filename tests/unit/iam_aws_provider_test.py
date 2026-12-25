# -*- coding: utf-8 -*-
# MinIO Python Library for Amazon S3 Compatible Cloud Storage, (C)
# [2014] - [2025] MinIO, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import json
import os
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import TestCase, mock

from urllib3 import PoolManager
from urllib3.exceptions import HTTPError, ReadTimeoutError

from minio.credentials import IamAwsProvider

_ROLE_PATH = "/latest/meta-data/iam/security-credentials/"


class _MetadataService(BaseHTTPRequestHandler):
    """Metadata service whose token API answers with token_status."""
    token_status = 200

    def _respond(self, status, body):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_PUT(self):  # pylint: disable=invalid-name
        """Handle IMDSv2 token request."""
        self._respond(self.token_status, b"token")

    def do_GET(self):  # pylint: disable=invalid-name
        """Return the token used as session token."""
        if self.path == _ROLE_PATH:
            self._respond(200, b"role")
            return
        self._respond(
            200,
            json.dumps({
                "Code": "Success",
                "AccessKeyId": "access",
                "SecretAccessKey": "secret",
                "Token": self.headers.get("X-aws-ec2-metadata-token", "none"),
                "Expiration": "2099-01-01T00:00:00Z",
            }).encode(),
        )

    def log_message(self, *args):  # pylint: disable=arguments-differ
        """Do not log requests."""


class IamAwsProviderTest(TestCase):
    def _session_token(self, token_status, http_client=None):
        handler = type(
            "Handler", (_MetadataService,), {"token_status": token_status},
        )
        server = HTTPServer(("127.0.0.1", 0), handler)
        thread = threading.Thread(target=server.serve_forever, args=(0.01,))
        thread.start()
        try:
            with mock.patch.dict(os.environ, clear=True):
                provider = IamAwsProvider(
                    custom_endpoint=f"http://127.0.0.1:{server.server_port}",
                    http_client=http_client,
                )
                return provider.retrieve().session_token
        finally:
            server.shutdown()
            thread.join()
            server.server_close()

    def test_imds_v2(self):
        self.assertEqual(self._session_token(200), "token")

    def test_imds_v1(self):
        for status in (403, 404, 405):
            with self.subTest(status=status):
                self.assertEqual(self._session_token(status), "none")

    def test_token_timeout(self):
        class Client(PoolManager):
            """Client which gets no response to token requests."""

            def urlopen(self, method, url, redirect=True, **kw):
                if method == "PUT":
                    raise ReadTimeoutError(None, url, "timed out")
                return super().urlopen(method, url, redirect, **kw)

        self.assertEqual(self._session_token(200, Client()), "none")

    def test_token_error(self):
        with self.assertRaises(ValueError):
            self._session_token(400)

    def test_no_metadata_service(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))  # reserved, but not listening
            with mock.patch.dict(os.environ, clear=True):
                provider = IamAwsProvider(
                    custom_endpoint=(
                        f"http://127.0.0.1:{sock.getsockname()[1]}"
                    ),
                )
                with self.assertRaises(HTTPError):
                    provider.retrieve()
