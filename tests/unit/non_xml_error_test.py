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

from urllib3.response import HTTPResponse

from minio import Minio
from minio.error import InvalidResponseError


class NonXMLErrorTest(TestCase):
    def test_body_not_utf8(self):
        http_client = mock.Mock()
        http_client.urlopen.side_effect = lambda *args, **kwargs: HTTPResponse(
            body="<h1>Passerelle défaillante</h1>".encode("latin-1"),
            headers={"content-type": "text/html; charset=iso-8859-1"},
            status=502,
        )
        client = Minio(
            endpoint="localhost:9000", region="us-east-1",
            http_client=http_client,
        )
        for trace in (False, True):
            with self.subTest(trace=trace):
                if trace:
                    client.trace_on(io.StringIO())
                with self.assertRaisesRegex(
                        InvalidResponseError,
                        "Response code: 502, .*Passerelle d\ufffdfaillante",
                ):
                    client.list_buckets().__next__()
