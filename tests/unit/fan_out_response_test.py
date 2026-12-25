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
from datetime import datetime, timezone
from unittest import TestCase, mock

from urllib3.response import HTTPResponse

from minio import Minio
from minio.args import PutObjectFanOutEntry
from minio.models import PutObjectFanOutResponse


class FanOutResponseTest(TestCase):
    @mock.patch('urllib3.PoolManager')
    def test_results(self, mock_connection):
        # As sent by MinIO, one line for each entry.
        body = (
            b'{"key":"a","etag":"e1","versionId":"v1",'
            b'"lastModified":"2025-01-07T09:57:45.204Z"}\n'
            b'{"key":"b","error":"Access Denied."}\n'
        )

        def urlopen(*_args, preload_content=True, **_kwargs):
            return HTTPResponse(
                body=io.BytesIO(body), status=200,
                preload_content=preload_content,
            )

        mock_connection.return_value.urlopen.side_effect = urlopen
        client = Minio(
            endpoint="localhost:9000", access_key="access",
            secret_key="secret", region="us-east-1",
        )
        response = client.put_object_fan_out(
            bucket_name="bucket",
            data=io.BytesIO(b"data"),
            length=4,
            entries=[
                PutObjectFanOutEntry(key="a"), PutObjectFanOutEntry(key="b"),
            ],
        )
        self.assertEqual(
            response.results,
            [
                PutObjectFanOutResponse.Result(
                    key="a", etag="e1", version_id="v1",
                    last_modified=datetime(
                        2025, 1, 7, 9, 57, 45, 204000, tzinfo=timezone.utc,
                    ),
                ),
                PutObjectFanOutResponse.Result(
                    key="b", etag="", error="Access Denied.",
                ),
            ],
        )
