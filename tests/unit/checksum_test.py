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

from minio.checksum import (MD5, Algorithm, Type, base64_string, make_headers,
                            new_hashers)


class AlgorithmTest(TestCase):
    def test_header(self):
        self.assertEqual(Algorithm.MD5.header(), "Content-MD5")
        self.assertEqual(Algorithm.CRC32C.header(), "x-amz-checksum-crc32c")
        self.assertEqual(Algorithm.SHA256.header(), "x-amz-checksum-sha256")

    def test_full_object_support(self):
        self.assertEqual(
            {algo for algo in Algorithm if algo.full_object_support()},
            {Algorithm.CRC32, Algorithm.CRC32C, Algorithm.CRC64NVME},
        )

    def test_composite_support(self):
        self.assertEqual(
            {algo for algo in Algorithm if algo.composite_support()},
            {Algorithm.CRC32, Algorithm.CRC32C,
             Algorithm.SHA1, Algorithm.SHA256},
        )

    def test_validate(self):
        Algorithm.CRC32C.validate(Type.COMPOSITE)
        Algorithm.CRC32C.validate(Type.FULL_OBJECT)
        Algorithm.CRC64NVME.validate(Type.FULL_OBJECT)
        Algorithm.SHA256.validate(Type.COMPOSITE)
        with self.assertRaises(ValueError):
            Algorithm.CRC64NVME.validate(Type.COMPOSITE)
        with self.assertRaises(ValueError):
            Algorithm.SHA256.validate(Type.FULL_OBJECT)
        with self.assertRaises(ValueError):
            Algorithm.MD5.validate(Type.COMPOSITE)

    def test_make_headers_md5(self):
        hashers = new_hashers([Algorithm.MD5])
        assert hashers
        hashers[Algorithm.MD5].update(b"hello")
        headers = make_headers(hashers, False, False)
        self.assertEqual(
            headers.get("Content-MD5"), base64_string(MD5.hash(b"hello")),
        )
        self.assertNotIn("x-amz-checksum-md5", headers)
