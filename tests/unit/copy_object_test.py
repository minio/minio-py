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

from datetime import datetime, timezone
from unittest import TestCase, mock

from minio import Minio
from minio.args import SourceObject

from .minio_mocks import MockConnection, MockResponse


class CopyObjectTest(TestCase):
    @mock.patch("urllib3.PoolManager")
    def test_etag_from_body(self, mock_connection):
        mock_server = MockConnection()
        mock_connection.return_value = mock_server
        mock_server.mock_add_request(
            MockResponse(
                "HEAD", "http://localhost:9000/bucket/source", {}, 200,
                {
                    "etag": "source-etag",
                    "content-length": "5",
                    "last-modified": "Thu, 24 Dec 2026 00:00:00 GMT",
                },
            ),
        )
        # S3 returns the ETag of the new object only in the body.
        mock_server.mock_add_request(
            MockResponse(
                "PUT", "http://localhost:9000/bucket/object", {}, 200, {},
                b'<CopyObjectResult><ETag>"etag"</ETag>'
                b"<LastModified>2026-12-24T00:00:01Z</LastModified>"
                b"</CopyObjectResult>",
            ),
        )
        result = Minio(endpoint="localhost:9000", secure=False).copy_object(
            bucket_name="bucket",
            object_name="object",
            source=SourceObject(bucket_name="bucket", object_name="source"),
        )
        self.assertEqual(result.etag, "etag")
        self.assertEqual(
            result.last_modified,
            datetime(2026, 12, 24, 0, 0, 1, tzinfo=timezone.utc),
        )
