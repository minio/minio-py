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


class SelectScanRangeTest(TestCase):
    def test_scan_range(self):
        for start, end, expected in (
                (None, None, None),
                (0, 100, "<Start>0</Start><End>100</End>"),
                (0, 0, "<Start>0</Start><End>0</End>"),
                (0, None, "<Start>0</Start>"),
                (5, None, "<Start>5</Start>"),
                (None, 100, "<End>100</End>"),
        ):
            with self.subTest(start=start, end=end):
                request = SelectObjectContentRequest(
                    expression="select * from S3Object",
                    input_serialization=(
                        SelectObjectContentRequest.CSVInputSerialization()
                    ),
                    output_serialization=(
                        SelectObjectContentRequest.CSVOutputSerialization()
                    ),
                    scan_start_range=start,
                    scan_end_range=end,
                )
                xml = marshal(request).decode()
                if expected is None:
                    self.assertNotIn("ScanRange", xml)
                else:
                    self.assertIn(f"<ScanRange>{expected}</ScanRange>", xml)
