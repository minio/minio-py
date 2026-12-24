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

from unittest import TestCase

from minio.minioadmin import MinioAdmin


class PeerInfoTest(TestCase):
    def test_sync_status(self):
        for sync_status, expected in (
                ("enable", "enable"),
                ("disable", "disable"),
                (True, "enable"),
                (False, "disable"),
                (None, None),
        ):
            with self.subTest(sync_status=sync_status):
                peer_info = MinioAdmin.PeerInfo(
                    deployment_id="id",
                    endpoint="https://site-a:9000",
                    bucket_bandwidth_limit=0,
                    bucket_bandwidth_set=False,
                    sync_status=sync_status,
                )
                self.assertEqual(peer_info.to_dict().get("sync"), expected)
