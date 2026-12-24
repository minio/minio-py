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

import io
from unittest import TestCase, mock

from minio import Minio
from minio.sse import SseCustomerKey

from .minio_mocks import MockConnection, MockResponse


class TraceTest(TestCase):
    def test_bucket_is_string(self):
        client = Minio(endpoint='localhost:9000')
        self.assertRaises(ValueError, client.trace_on, None)

    @mock.patch("urllib3.PoolManager")
    def test_secrets_are_redacted(self, mock_connection):
        ssec = SseCustomerKey(b"k" * 32)
        sse_key = ssec.headers()["X-Amz-Server-Side-Encryption-Customer-Key"]
        mock_server = MockConnection()
        mock_connection.return_value = mock_server
        # The request itself must still carry the real values.
        mock_server.mock_add_request(
            MockResponse(
                "HEAD",
                "https://localhost:9000/bucket/object",
                {
                    "X-Amz-Security-Token": "sts-token",
                    "X-Amz-Server-Side-Encryption-Customer-Key": sse_key,
                },
                200,
                response_headers={"content-length": "0"},
                content=b"",
            ),
        )
        client = Minio(
            endpoint="localhost:9000",
            access_key="access",
            secret_key="secret",
            session_token="sts-token",
            region="us-east-1",
        )
        stream = io.StringIO()
        client.trace_on(stream)
        client.stat_object(
            bucket_name="bucket", object_name="object", ssec=ssec,
        )
        trace = stream.getvalue()
        self.assertNotIn("sts-token", trace)
        self.assertNotIn(sse_key, trace)
        self.assertIn("X-Amz-Security-Token: *REDACTED*", trace)
        self.assertIn(
            "X-Amz-Server-Side-Encryption-Customer-Key: *REDACTED*", trace,
        )
