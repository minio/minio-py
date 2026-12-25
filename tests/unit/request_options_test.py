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
import os
import tempfile
from unittest import TestCase, mock

from urllib3.response import HTTPResponse

from minio import Minio
from minio.args import PutObjectFanOutEntry
from minio.compat import HTTPHeaderDict, HTTPQueryDict


class RequestOptionsTest(TestCase):
    """Options of a method must be used for all of its requests."""

    def setUp(self):
        patcher = mock.patch("urllib3.PoolManager")
        patcher.start().return_value.urlopen.side_effect = self._urlopen
        self.addCleanup(patcher.stop)
        self.requests = []
        self.client = Minio(
            endpoint="localhost:9000", access_key="access",
            secret_key="secret",
        )

    def _urlopen(self, method, url, headers, body=None, **_kwargs):
        self.requests.append((method, url, headers, body))
        return HTTPResponse(
            body=io.BytesIO(), headers={"etag": "etag"}, status=200,
        )

    def test_fget_object(self):
        with tempfile.TemporaryDirectory() as directory:
            self.client.fget_object(
                bucket_name="bucket",
                object_name="object",
                file_path=os.path.join(directory, "file"),
                region="us-west-2",
                extra_headers=HTTPHeaderDict(
                    {"x-amz-request-payer": "requester"},
                ),
                extra_query_params=HTTPQueryDict({"x-id": "test"}),
            )
        self.assertEqual(
            [request[0] for request in self.requests], ["HEAD", "GET"],
        )
        for _, url, headers, _ in self.requests:
            self.assertEqual(headers["x-amz-request-payer"], "requester")
            self.assertIn("x-id=test", url)

    def test_put_object_fan_out_region(self):
        self.client.put_object_fan_out(
            bucket_name="bucket",
            data=io.BytesIO(b"data"),
            length=4,
            entries=[PutObjectFanOutEntry(key="object")],
            region="us-west-2",
        )
        # There is no request to look the region up.
        self.assertEqual([request[0] for request in self.requests], ["POST"])
        self.assertIn(b"/us-west-2/s3/aws4_request", self.requests[0][3])
