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

from minio import Minio
from minio.args import SourceObject
from minio.compat import HTTPHeaderDict, HTTPQueryDict
from minio.error import S3Error

from .minio_mocks import MockResponse

_XML = {"content-type": "application/xml"}


class RegionArgumentTest(TestCase):
    """
    A caller without permission for GetBucketLocation passes region to skip
    the lookup, so no request of the operation may look the region up.
    """

    def setUp(self):
        patcher = mock.patch("urllib3.PoolManager")
        patcher.start().return_value.urlopen.side_effect = self._urlopen
        self.addCleanup(patcher.stop)
        self.requests = []
        self.fail_parts = False
        self.client = Minio(
            endpoint="localhost:9000", access_key="access",
            secret_key="secret",
        )
        self.args = {
            "bucket_name": "bucket",
            "object_name": "object",
            "region": "us-west-2",
        }

    def _urlopen(self, method, url, headers, **_kwargs):
        query = url.partition("?")[2]
        self.requests.append(
            (method, "location" in query, headers["Authorization"]),
        )
        if "location" in query or (self.fail_parts and "partNumber" in query):
            return MockResponse(
                method, url, {}, 403, _XML,
                b"<Error><Code>AccessDenied</Code></Error>",
            )
        content = b""
        if "uploads" in query:
            content = (
                b"<InitiateMultipartUploadResult><Bucket>bucket</Bucket>"
                b"<Key>object</Key><UploadId>id</UploadId>"
                b"</InitiateMultipartUploadResult>"
            )
        elif method == "POST":
            content = (
                b"<CompleteMultipartUploadResult><ETag>etag</ETag>"
                b"</CompleteMultipartUploadResult>"
            )
        elif headers.get("x-amz-copy-source"):
            content = b"<CopyPartResult><ETag>etag</ETag></CopyPartResult>"
        return MockResponse(
            method, url, {}, 204 if method == "DELETE" else 200,
            {**_XML, "etag": "etag", "content-length": str(5 << 20)}, content,
        )

    def _check(self, methods):
        self.assertEqual([request[0] for request in self.requests], methods)
        for _, is_location, authorization in self.requests:
            self.assertFalse(is_location)
            self.assertIn("/us-west-2/s3/", authorization)

    def _put(self, num_parallel_uploads):
        self.client.put_object(
            data=io.BytesIO(bytes(6 << 20)), length=6 << 20,
            part_size=5 << 20, num_parallel_uploads=num_parallel_uploads,
            **self.args,
        )

    def test_multipart_put_object(self):
        for num_parallel_uploads in (1, 3):
            with self.subTest(num_parallel_uploads=num_parallel_uploads):
                self.requests.clear()
                self._put(num_parallel_uploads)
                self._check(["POST", "PUT", "PUT", "POST"])

    def test_multipart_put_object_abort(self):
        self.fail_parts = True
        with self.assertRaises(S3Error):
            self._put(1)
        self._check(["POST", "PUT", "DELETE"])

    def test_append_object(self):
        self.client.append_object(data=b"x", length=1, **self.args)
        self._check(["HEAD", "PUT"])

    def test_compose_object(self):
        source = SourceObject(
            bucket_name="bucket", object_name="source", region="us-west-2",
        )
        self.client.compose_object(sources=[source, source], **self.args)
        self._check(["HEAD", "HEAD", "POST", "PUT", "PUT", "POST"])


class ComposeExtraArgumentsTest(TestCase):
    """compose_object() and put_object() create the same multipart upload."""

    @mock.patch("urllib3.PoolManager")
    def test_extra_arguments(self, pool_manager):
        requests = []

        def urlopen(method, url, headers, **_kwargs):
            requests.append((method, url, headers))
            return MockResponse(
                method, url, {}, 403, _XML,
                b"<Error><Code>AccessDenied</Code></Error>",
            )

        pool_manager.return_value.urlopen.side_effect = urlopen
        client = Minio(
            endpoint="localhost:9000", access_key="access",
            secret_key="secret", region="us-east-1",
        )
        args = {
            "bucket_name": "bucket",
            "object_name": "object",
            "extra_headers": HTTPHeaderDict(
                {"x-amz-storage-class": "REDUCED_REDUNDANCY"},
            ),
            "extra_query_params": HTTPQueryDict({"x-id": "test"}),
        }
        source = SourceObject(
            bucket_name="source", object_name="object",
            object_size=6 << 20, match_etag="etag",
        )
        with self.assertRaises(S3Error):
            client.compose_object(sources=[source, source], **args)
        with self.assertRaises(S3Error):
            client.put_object(
                data=io.BytesIO(bytes(6 << 20)), length=6 << 20,
                part_size=5 << 20, **args,
            )

        self.assertEqual(len(requests), 2)
        for method, url, headers in requests:
            self.assertEqual(method, "POST")
            self.assertIn("uploads=", url)
            self.assertIn("x-id=test", url)
            self.assertEqual(
                headers["x-amz-storage-class"], "REDUCED_REDUNDANCY",
            )
