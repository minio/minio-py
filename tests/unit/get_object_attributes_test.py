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

from unittest import TestCase, mock

from minio import Minio
from minio.helpers import _DEFAULT_USER_AGENT
from minio.models import Part

from .minio_mocks import MockConnection, MockResponse


class GetObjectAttributesTest(TestCase):
    @mock.patch('urllib3.PoolManager')
    def test_object_parts(self, mock_connection):
        mock_server = MockConnection()
        mock_connection.return_value = mock_server
        mock_server.mock_add_request(
            MockResponse(
                "GET",
                "https://localhost:9000/bucket/object?attributes=",
                {"User-Agent": _DEFAULT_USER_AGENT},
                200,
                content=b'''<?xml version="1.0" encoding="UTF-8"?>
<GetObjectAttributesResponse xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <ETag>c9e2ed8a-2</ETag>
  <ObjectParts>
    <IsTruncated>false</IsTruncated>
    <MaxParts>1000</MaxParts>
    <NextPartNumberMarker>2</NextPartNumberMarker>
    <PartNumberMarker>0</PartNumberMarker>
    <Part>
      <PartNumber>1</PartNumber>
      <Size>5242880</Size>
      <ChecksumCRC32C>yZRlqg==</ChecksumCRC32C>
    </Part>
    <Part>
      <PartNumber>2</PartNumber>
      <Size>7</Size>
      <ChecksumCRC32C>4waSgw==</ChecksumCRC32C>
    </Part>
    <PartsCount>2</PartsCount>
  </ObjectParts>
</GetObjectAttributesResponse>''',
            ),
        )
        client = Minio(endpoint='localhost:9000')
        result = client.get_object_attributes(
            bucket_name='bucket',
            object_name='object',
            object_attributes=["ETag", "ObjectParts"],
        ).result
        self.assertEqual(result.etag, "c9e2ed8a-2")
        self.assertEqual(result.object_parts.parts_count, 2)
        self.assertEqual(
            result.object_parts.parts,
            [
                Part(part_number=1, size=5242880, checksum_crc32c="yZRlqg=="),
                Part(part_number=2, size=7, checksum_crc32c="4waSgw=="),
            ],
        )
