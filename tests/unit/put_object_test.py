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
from unittest import TestCase

from minio import Minio


class PutObjectTest(TestCase):
    def test_object_is_string(self):
        client = Minio(endpoint='localhost:9000')
        with self.assertRaises(TypeError):
            client.put_object(
                bucket_name='hello',
                object_name=1234,
                data=1,
                length=iter([1, 2, 3]),
            )

    def test_object_is_not_empty_string(self):
        client = Minio(endpoint='localhost:9000')
        with self.assertRaises(ValueError):
            client.put_object(
                bucket_name='hello',
                object_name=' \t \n ',
                data=1,
                length=iter([1, 2, 3]),
            )

    def test_length_is_string(self):
        client = Minio(endpoint='localhost:9000')
        with self.assertRaises(TypeError):
            client.put_object(
                bucket_name='hello',
                object_name=1234,
                data='1',
                length=iter([1, 2, 3]),
            )

    def test_length_is_not_empty_string(self):
        client = Minio(endpoint='localhost:9000')
        with self.assertRaises(ValueError):
            client.put_object(
                bucket_name='hello',
                object_name=' \t \n ',
                data=-1,
                length=iter([1, 2, 3]),
            )

    def test_read_part_data_short_reads(self):
        class ShortReader(io.BytesIO):
            """Return at most 3 bytes per read, as sockets and pipes may."""

            def read(self, size=-1):
                return super().read(min(size, 3))

        data = b"0123456789"
        for size, part_data, expected in (
                (8, b"", b"01234567"),
                (8, b"x", b"x0123456"),
                (20, b"", data),
                (1, b"x", b"x"),
                (0, b"", b""),
        ):
            with self.subTest(size=size, part_data=part_data):
                self.assertEqual(
                    Minio._read_part_data(
                        stream=ShortReader(data), size=size,
                        part_data=part_data,
                    ),
                    expected,
                )
