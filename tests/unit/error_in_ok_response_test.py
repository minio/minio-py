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
from minio.compat import HTTPHeaderDict
from minio.error import S3Error
from minio.models import Part

_ERROR = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    '<Error><Code>InternalError</Code>'
    '<Message>We encountered an internal error. Please try again.</Message>'
    '<RequestId>656c76696e6727732072657175657374</RequestId>'
    '<HostId>Uuag1LuByRx9e6j5Onimru9pO4ZVKnJ2Qz7/C1NPcfTWAtRPfTaOFg==</HostId>'
    '</Error>'
)

_COPY_RESULT = (
    '<CopyObjectResult>'
    '<LastModified>2009-10-12T17:50:30.000Z</LastModified>'
    '<ETag>"9b2cf535f27731c974343645a3985328"</ETag>'
    '</CopyObjectResult>'
)


def _response(data):
    response = mock.Mock()
    response.data = data.encode()
    response.headers = HTTPHeaderDict()
    return response


def _source():
    return mock.Mock(offset=None, length=None, headers=HTTPHeaderDict())


class ErrorInOkResponseTest(TestCase):
    def _client(self, data):
        client = Minio(
            endpoint="localhost:9000",
            access_key="minio",
            secret_key="minio123",
        )
        client._execute = mock.Mock(return_value=_response(data))
        return client

    def _assert_internal_error(self, func):
        with self.assertRaises(S3Error) as ctx:
            func()
        self.assertEqual(ctx.exception.code, "InternalError")

    def test_complete_multipart_upload(self):
        client = self._client(_ERROR)
        self._assert_internal_error(
            lambda: client._complete_multipart_upload(
                bucket_name="my-bucket",
                object_name="my-object",
                upload_id="upload-id",
                parts=[Part(part_number=1, etag="etag")],
            ),
        )

    def test_copy_object(self):
        client = self._client(_ERROR)
        self._assert_internal_error(
            lambda: client._copy_object(
                bucket_name="my-bucket",
                object_name="my-object",
                source=_source(),
            ),
        )

    def test_upload_part_copy(self):
        client = self._client(_ERROR)
        self._assert_internal_error(
            lambda: client._upload_part_copy(
                bucket_name="my-bucket",
                object_name="my-object",
                upload_id="upload-id",
                part_number=1,
                headers=HTTPHeaderDict(),
            ),
        )

    def test_copy_object_success(self):
        client = self._client(_COPY_RESULT)
        result = client._copy_object(
            bucket_name="my-bucket",
            object_name="my-object",
            source=_source(),
        )
        self.assertEqual(
            result.last_modified,
            datetime(2009, 10, 12, 17, 50, 30, tzinfo=timezone.utc),
        )
