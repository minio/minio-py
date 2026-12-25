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
from minio.models import NotificationConfig


class NotificationConfigTest(TestCase):
    def test_config(self):
        config = NotificationConfig(
            queue_config_list=[
                NotificationConfig.QueueConfig(
                    queue="QUEUE-ARN-OF-THIS-BUCKET",
                    events=['s3:ObjectCreated:*'],
                    config_id="1",
                    prefix_filter_rule=NotificationConfig.PrefixFilterRule(
                        "abc",
                    ),
                ),
            ],
        )
        xml.marshal(config)

        config = xml.unmarshal(
            NotificationConfig,
            """<NotificationConfiguration>
  <CloudFunctionConfiguration>
    <Id>ObjectCreatedEvents</Id>
    <CloudFunction>arn:aws:lambda:us-west-2:35667example:function:CreateThumbnail</CloudFunction>
    <Event>s3:ObjectCreated:*</Event>
  </CloudFunctionConfiguration>
  <QueueConfiguration>
      <Id>1</Id>
      <Filter>
          <S3Key>
              <FilterRule>
                  <Name>prefix</Name>
                  <Value>images/</Value>
              </FilterRule>
              <FilterRule>
                  <Name>suffix</Name>
                  <Value>.jpg</Value>
              </FilterRule>
          </S3Key>
     </Filter>
     <Queue>arn:aws:sqs:us-west-2:444455556666:s3notificationqueue</Queue>
     <Event>s3:ObjectCreated:Put</Event>
  </QueueConfiguration>
</NotificationConfiguration>""",
        )
        xml.marshal(config)

    def test_filter_rule_names(self):
        # AWS S3 returns the names capitalized.
        for prefix, suffix in (("prefix", "suffix"), ("Prefix", "Suffix")):
            with self.subTest(prefix=prefix, suffix=suffix):
                config = xml.unmarshal(
                    NotificationConfig,
                    f"""<NotificationConfiguration>
  <QueueConfiguration>
    <Filter>
      <S3Key>
        <FilterRule>
          <Name>{prefix}</Name>
          <Value>images/</Value>
        </FilterRule>
        <FilterRule>
          <Name>{suffix}</Name>
          <Value>.jpg</Value>
        </FilterRule>
      </S3Key>
    </Filter>
    <Queue>arn:aws:sqs:us-west-2:444455556666:s3notificationqueue</Queue>
    <Event>s3:ObjectCreated:Put</Event>
  </QueueConfiguration>
</NotificationConfiguration>""",
                )
                queue_config = config.queue_config_list[0]
                self.assertEqual(
                    queue_config.prefix_filter_rule,
                    NotificationConfig.PrefixFilterRule("images/"),
                )
                self.assertEqual(
                    queue_config.suffix_filter_rule,
                    NotificationConfig.SuffixFilterRule(".jpg"),
                )
