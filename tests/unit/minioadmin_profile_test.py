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

import zipfile
from io import BytesIO
from unittest import TestCase, mock

from urllib3.response import HTTPResponse

from minio.credentials import StaticProvider
from minio.minioadmin import MinioAdmin


class ProfileStartTest(TestCase):
    def test_zip_archive(self):
        archive = BytesIO()
        with zipfile.ZipFile(archive, "w") as writer:
            writer.writestr("profile-cpu.pprof", b"\x1f\x8b\x08\x00")
        http_client = mock.Mock()
        http_client.urlopen.return_value = HTTPResponse(
            body=archive.getvalue(), status=200,
        )
        admin = MinioAdmin(
            endpoint="localhost:9000",
            credentials=StaticProvider("minio", "minio123"),
            http_client=http_client,
        )
        with zipfile.ZipFile(BytesIO(admin.profile_start(("cpu",)))) as reader:
            self.assertEqual(
                reader.read("profile-cpu.pprof"), b"\x1f\x8b\x08\x00",
            )
