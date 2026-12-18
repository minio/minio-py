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
from unittest import TestCase, mock

from minio.credentials import StaticProvider
from minio.minioadmin import MinioAdmin


class GroupRemoveTest(TestCase):
    def _sent_body(self, **kwargs):
        admin = MinioAdmin(
            endpoint="localhost:9000",
            credentials=StaticProvider("minio", "minio123"),
        )
        admin._url_open = mock.Mock(return_value=mock.Mock(data=b""))
        admin.group_remove("my-group", **kwargs)
        return json.loads(admin._url_open.call_args.kwargs["body"])

    def test_remove_group(self):
        self.assertEqual(
            self._sent_body(),
            {"group": "my-group", "isRemove": True},
        )

    def test_remove_members(self):
        self.assertEqual(
            self._sent_body(members=["alice", "bob"]),
            {"group": "my-group", "isRemove": True,
             "members": ["alice", "bob"]},
        )

    def test_remove_single_member_string(self):
        self.assertEqual(
            self._sent_body(members="alice"),
            {"group": "my-group", "isRemove": True, "members": ["alice"]},
        )
