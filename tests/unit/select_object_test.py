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

import sys
from binascii import crc32
from io import BytesIO
from unittest import TestCase

from minio.models import SelectObjectResponse


def _message(event_type, payload=b""):
    headers = b""
    for name, value in [
            (":message-type", "event"),
            (":event-type", event_type),
    ]:
        headers += bytes([len(name)]) + name.encode() + b"\x07"
        headers += len(value).to_bytes(2, "big") + value.encode()
    total_length = 12 + len(headers) + len(payload) + 4
    prelude = (
        total_length.to_bytes(4, "big") + len(headers).to_bytes(4, "big")
    )
    prelude += (crc32(prelude) & 0xffffffff).to_bytes(4, "big")
    message = prelude + headers + payload
    return message + (crc32(message) & 0xffffffff).to_bytes(4, "big")


class _Response(BytesIO):
    headers: dict = {}

    def isclosed(self):
        return False

    def release_conn(self):
        pass


def _select_response(data):
    return SelectObjectResponse(
        response=_Response(data),
        bucket_name="my-bucket",
        region="us-east-1",
        object_name="my-object",
    )


class SelectObjectResponseTest(TestCase):
    def test_records(self):
        data = (
            _message("Records", b"a,b\n") +
            _message("Stats", b"<Stats><BytesScanned>4</BytesScanned>"
                     b"<BytesProcessed>4</BytesProcessed>"
                     b"<BytesReturned>4</BytesReturned></Stats>") +
            _message("End")
        )
        response = _select_response(data)
        self.assertEqual(b"".join(response.stream()), b"a,b\n")
        self.assertEqual(response.stats().bytes_scanned, "4")

    def test_many_continuation_messages(self):
        # MinIO sends a Cont message every second while a query runs, so a
        # long scan without matching records produces many of them in a row.
        count = sys.getrecursionlimit() + 100
        data = (
            _message("Cont") * count +
            _message("Records", b"a,b\n") +
            _message("End")
        )
        response = _select_response(data)
        self.assertEqual(b"".join(response.stream()), b"a,b\n")
