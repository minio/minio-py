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

import copy
import pickle
from threading import Lock
from unittest import TestCase

import urllib3

from minio.error import S3Error, ServerError


class ErrorPickleTest(TestCase):
    def test_s3_error(self):
        body = (
            b"<Error><Code>NoSuchKey</Code><Message>not found</Message>"
            b"<Key>object</Key><BucketName>bucket</BucketName></Error>"
        )
        error = S3Error.new(
            urllib3.HTTPResponse(
                body=body,
                headers={"x-amz-request-id": "id"},
                status=404,
                connection=Lock(),  # like a connection, cannot be pickled
            ),
        )
        for name, duplicate in (
                ("pickle", pickle.loads(pickle.dumps(error))),
                ("copy", copy.copy(error)),
        ):
            with self.subTest(name):
                self.assertEqual(duplicate, error)
                self.assertEqual(str(duplicate), str(error))
                self.assertEqual(duplicate.response.status, 404)
                self.assertEqual(duplicate.response.data, body)
                self.assertEqual(
                    duplicate.response.headers["x-amz-request-id"], "id",
                )

    def test_server_error(self):
        error = pickle.loads(pickle.dumps(ServerError("failed", 503)))
        self.assertEqual(str(error), "failed")
        self.assertEqual(error.status_code, 503)
