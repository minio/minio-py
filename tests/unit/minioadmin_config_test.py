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

from io import BytesIO
from unittest import TestCase, mock
from urllib.parse import parse_qs, urlsplit

from urllib3.response import HTTPResponse

from minio.credentials import StaticProvider
from minio.crypto import encrypt
from minio.minioadmin import MinioAdmin


class ConfigGetTest(TestCase):
    def _config_get(self, key, response):
        """Return result, API name and query of config_get()."""
        http_client = mock.Mock()
        http_client.urlopen.side_effect = (
            lambda *args, preload_content=True, **kwargs: HTTPResponse(
                body=BytesIO(response), status=200,
                preload_content=preload_content,
            )
        )
        admin = MinioAdmin(
            endpoint="localhost:9000",
            credentials=StaticProvider("minio", "minio123"),
            http_client=http_client,
        )
        result = admin.config_get(key)
        url = urlsplit(http_client.urlopen.call_args.args[1])
        return (
            result,
            url.path.rpartition("/")[2],
            parse_qs(url.query, keep_blank_values=True),
        )

    def test_without_key(self):
        # The server rejects get-config-kv without a key, and does not
        # encrypt the help response.
        self.assertEqual(
            self._config_get(None, b'{"subSys": ""}'),
            ('{"subSys": ""}', "help-config-kv",
             {"key": [""], "subSys": [""]}),
        )

    def test_with_key(self):
        self.assertEqual(
            self._config_get("api", encrypt(b"api cors=*", "minio123")),
            ("api cors=*", "get-config-kv", {"key": ["api"]}),
        )
