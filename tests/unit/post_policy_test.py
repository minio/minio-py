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

import base64
import json
from datetime import datetime, timedelta, timezone
from unittest import TestCase

from minio.credentials import Credentials
from minio.models import PostPolicy


def _conditions(policy: PostPolicy) -> list:
    form_data = policy.form_data(Credentials("access", "secret"), "us-east-1")
    return json.loads(base64.b64decode(form_data["policy"]))["conditions"]


class PostPolicyTest(TestCase):
    def setUp(self):
        self.policy = PostPolicy(
            "bucket", datetime.now(timezone.utc) + timedelta(days=1),
        )
        self.policy.add_equals_condition("key", "photo.jpg")

    def test_remove_equals_condition_with_dollar(self):
        self.policy.add_equals_condition("$Content-Type", "image/jpeg")
        self.policy.remove_equals_condition("$Content-Type")
        self.assertNotIn(
            ["eq", "$Content-Type", "image/jpeg"], _conditions(self.policy),
        )

    def test_remove_starts_with_condition_with_dollar(self):
        self.policy.add_starts_with_condition("$x-amz-meta-user", "a")
        self.policy.remove_starts_with_condition("$x-amz-meta-user")
        self.assertNotIn(
            ["starts-with", "$x-amz-meta-user", "a"],
            _conditions(self.policy),
        )

    def test_remove_missing_condition(self):
        self.policy.remove_equals_condition("Content-Type")
        self.policy.remove_starts_with_condition("x-amz-meta-user")
        self.assertIn(["eq", "$key", "photo.jpg"], _conditions(self.policy))
