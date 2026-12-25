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

from minio.models import SelectObjectContentRequest
from minio.xml import marshal

Request = SelectObjectContentRequest


class SelectEnumTest(TestCase):
    def _check(self, input_serialization, output_serialization, *elements):
        xml = marshal(Request(
            expression="select * from S3Object",
            input_serialization=input_serialization,
            output_serialization=output_serialization,
        )).decode()
        for element in elements:
            self.assertIn(element, xml)

    def test_csv(self):
        elements = (
            "<CompressionType>GZIP</CompressionType>",
            "<FileHeaderInfo>USE</FileHeaderInfo>",
            "<QuoteFields>ASNEEDED</QuoteFields>",
        )
        self._check(
            Request.CSVInputSerialization(
                compression_type=Request.CompressionType.GZIP,
                file_header_info=Request.FileHeaderInfo.USE,
            ),
            Request.CSVOutputSerialization(
                quote_fields=Request.QuoteFields.ASNEEDED,
            ),
            *elements,
        )
        # Plain strings work as well.
        self._check(
            Request.CSVInputSerialization(
                compression_type="GZIP", file_header_info="USE",
            ),
            Request.CSVOutputSerialization(quote_fields="ASNEEDED"),
            *elements,
        )

    def test_json(self):
        self._check(
            Request.JSONInputSerialization(
                compression_type=Request.CompressionType.BZIP2,
                json_type=Request.JsonType.LINES,
            ),
            Request.JSONOutputSerialization(),
            "<CompressionType>BZIP2</CompressionType>",
            "<Type>LINES</Type>",
        )
