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

from minio.models import AccessControlPolicy
from minio.xml import unmarshal

_ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"


def _grant(grantee_type, grantee, permission):
    return (
        '<Grant><Grantee xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"'
        f' xsi:type="{grantee_type}">{grantee}</Grantee>'
        f"<Permission>{permission}</Permission></Grant>"
    )


class AccessControlPolicyTest(TestCase):
    def test_grants(self):
        policy = unmarshal(
            AccessControlPolicy,
            '<AccessControlPolicy '
            'xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
            "<Owner><ID>owner</ID></Owner><AccessControlList>" +
            _grant("CanonicalUser", "<ID>owner</ID>", "FULL_CONTROL") +
            _grant("CanonicalUser", "<ID>user1</ID>", "READ") +
            _grant("CanonicalUser", "<ID>user2</ID>", "READ") +
            _grant("Group", f"<URI>{_ALL_USERS}</URI>", "READ") +
            "</AccessControlList></AccessControlPolicy>",
        )
        self.assertEqual(
            [
                grant.grantee.grantee_type
                for grant in policy.access_control_list.grants
            ],
            ["CanonicalUser", "CanonicalUser", "CanonicalUser", "Group"],
        )
        self.assertEqual(
            policy.grant_acl,
            {
                "X-Amz-Grant-Full-Control": "id=owner",
                "X-Amz-Grant-Read": f"id=user1, id=user2, uri={_ALL_USERS}",
            },
        )

    def test_grantee_type_element(self):
        # MinIO sends the type as element, too.
        policy = unmarshal(
            AccessControlPolicy,
            "<AccessControlPolicy><AccessControlList><Grant><Grantee>"
            "<Type>CanonicalUser</Type></Grantee>"
            "<Permission>FULL_CONTROL</Permission></Grant>"
            "</AccessControlList></AccessControlPolicy>",
        )
        self.assertEqual(
            policy.access_control_list.grants[0].grantee.grantee_type,
            AccessControlPolicy.GranteeType.CanonicalUser,
        )
