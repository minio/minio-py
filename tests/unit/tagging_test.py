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

from minio import xml
from minio.models import Tagging, Tags


class TaggingTest(TestCase):
    def test_tagging(self):
        tags = Tags()
        tags["Project"] = "Project One"
        tags["User"] = "jsmith"
        tagging = Tagging(tags)
        xml.marshal(tagging)

        config = xml.unmarshal(
            Tagging,
            """<Tagging xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <TagSet>
    <Tag>
      <Key>key1</Key>
      <Value>value1</Value>
    </Tag>
    <Tag>
      <Key>key2</Key>
      <Value>value2</Value>
    </Tag>
  </TagSet>
</Tagging>""",
        )
        xml.marshal(config)

    def test_update_existing_key_at_limit(self):
        for tags, limit in ((Tags.new_object_tags(), 10),
                            (Tags.new_bucket_tags(), 50)):
            for i in range(limit):
                tags[f"key{i}"] = "value"
            tags["key0"] = "updated"
            self.assertEqual(tags["key0"], "updated")
            self.assertEqual(len(tags), limit)
            with self.assertRaises(ValueError):
                tags["new-key"] = "value"
