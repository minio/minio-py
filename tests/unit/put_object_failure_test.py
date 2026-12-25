# -*- coding: utf-8 -*-
# MinIO Python Library for Amazon S3 Compatible Cloud Storage,
# (C) 2026 MinIO, Inc.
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

import threading
import time
from io import BytesIO
from unittest import TestCase, mock

from urllib3 import HTTPResponse

from minio import Minio
from minio.error import S3Error

PART_SIZE = 5 * 1024 * 1024


class Stream:
    """Stream of zeros which optionally fails after some reads."""

    def __init__(self, fail_after=None):
        self.reads = 0
        self._fail_after = fail_after

    def read(self, size):
        if self.reads == self._fail_after:
            raise OSError("stream failed")
        self.reads += 1
        return bytes(size)


class Server:
    """Mock server recording the order of finished requests."""

    def __init__(self, fail_part=False, fail_abort=False):
        self.finished = []
        self._fail_part = fail_part
        self._fail_abort = fail_abort

    def urlopen(self, method, url, **_kwargs):
        status, body = 200, b""
        if method == "POST" and "uploads=" in url:
            body = (
                b"<InitiateMultipartUploadResult><Bucket>bucket</Bucket>"
                b"<Key>object</Key><UploadId>id</UploadId>"
                b"</InitiateMultipartUploadResult>"
            )
        elif method == "PUT":
            time.sleep(0.05)
            if self._fail_part:
                status, body = 400, b"<Error><Code>PartFailed</Code></Error>"
        elif method == "DELETE":
            status = 204
            if self._fail_abort:
                status, body = 403, b"<Error><Code>AbortDenied</Code></Error>"
        self.finished.append(method)
        return HTTPResponse(
            body=BytesIO(body),
            status=status,
            headers={"etag": '"etag"', "content-type": "application/xml"},
            preload_content=True,
        )


@mock.patch("urllib3.PoolManager")
class PutObjectFailureTest(TestCase):
    def _put_object(self, pool_manager, server, stream, parts):
        pool_manager.return_value.urlopen.side_effect = server.urlopen
        client = Minio(
            endpoint="localhost:9000",
            access_key="access",
            secret_key="secret",
            region="us-east-1",
        )
        client.put_object(
            bucket_name="bucket",
            object_name="object",
            data=stream,
            length=parts * PART_SIZE,
            part_size=PART_SIZE,
        )

    def test_failed_stream(self, pool_manager):
        server = Server()
        threads = set(threading.enumerate())
        with self.assertRaisesRegex(OSError, "stream failed"):
            self._put_object(pool_manager, server, Stream(fail_after=2), 4)
        for thread in set(threading.enumerate()) - threads:
            thread.join(1)
            self.assertFalse(thread.is_alive(), "upload thread is running")
        # Parts which arrive after the abort would stay on the server.
        self.assertEqual(server.finished[-1], "DELETE")

    def test_failed_part(self, pool_manager):
        stream = Stream()
        with self.assertRaises(S3Error) as context:
            self._put_object(
                pool_manager, Server(fail_part=True), stream, 100,
            )
        self.assertEqual(context.exception.code, "PartFailed")
        self.assertLess(stream.reads, 10)

    def test_failed_abort(self, pool_manager):
        with self.assertRaises(S3Error) as context:
            self._put_object(
                pool_manager,
                Server(fail_part=True, fail_abort=True),
                Stream(),
                2,
            )
        self.assertEqual(context.exception.code, "PartFailed")
