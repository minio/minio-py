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
from io import BytesIO
from unittest import TestCase, mock

from urllib3.response import HTTPResponse

from minio.credentials import StaticProvider
from minio.crypto import decrypt
from minio.minioadmin import MinioAdmin


class RemoveSiteReplicationTest(TestCase):
    def _sent_body(self, **kwargs):
        admin = MinioAdmin(
            endpoint="localhost:9000",
            credentials=StaticProvider("minio", "minio123"),
        )
        admin._url_open = mock.Mock(return_value=mock.Mock(data=b""))
        admin.remove_site_replication(**kwargs)
        body = admin._url_open.call_args.kwargs["body"]
        return json.loads(decrypt(
            HTTPResponse(body=BytesIO(body), preload_content=False),
            "minio123",
        ))

    def test_remove_all_sites(self):
        self.assertEqual(self._sent_body(all_sites=True), {"all": True})

    def test_remove_sites(self):
        self.assertEqual(
            self._sent_body(sites=["site-a", "site-b"]),
            {"sites": ["site-a", "site-b"]},
        )

    def test_remove_single_site_string(self):
        self.assertEqual(
            self._sent_body(sites="site-a"), {"sites": ["site-a"]},
        )
