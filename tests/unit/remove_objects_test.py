# -*- coding: utf-8 -*-
# MinIO Python Library for Amazon S3 Compatible Cloud Storage, (C)
# [2014] - [2025] MinIO, Inc.
#
# Licensed under the Apache License, Version 2.0 (the 'License');
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an 'AS IS' BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import itertools
from datetime import datetime
from unittest import TestCase, mock

from minio import Minio
from minio.helpers import _DEFAULT_USER_AGENT
from minio.models import DeleteRequest

from .minio_mocks import MockConnection, MockResponse


class RemoveObjectsTest(TestCase):
    @mock.patch('urllib3.PoolManager')
    def test_object_is_list(self, mock_connection):
        mock_server = MockConnection()
        mock_connection.return_value = mock_server
        mock_server.mock_add_request(
            MockResponse('POST',
                         'https://localhost:9000/hello?delete=',
                         {'User-Agent': _DEFAULT_USER_AGENT,
                          'Content-Md5': 'Te1kmIjQRNNz70DJjsrD8A=='}, 200,
                         content=b'<Delete/>')
        )
        client = Minio(endpoint='localhost:9000')
        for err in client.remove_objects(
                bucket_name="hello",
                objects=[
                    DeleteRequest.Object("Ab"), DeleteRequest.Object("c"),
                ],
        ):
            print(err)

    @mock.patch('urllib3.PoolManager')
    def test_object_is_tuple(self, mock_connection):
        mock_server = MockConnection()
        mock_connection.return_value = mock_server
        mock_server.mock_add_request(
            MockResponse('POST',
                         'https://localhost:9000/hello?delete=',
                         {'User-Agent': _DEFAULT_USER_AGENT,
                          'Content-Md5': 'Te1kmIjQRNNz70DJjsrD8A=='}, 200,
                         content=b'<Delete/>')
        )
        client = Minio(endpoint='localhost:9000')
        for err in client.remove_objects(
                bucket_name="hello",
                objects=(
                    DeleteRequest.Object("Ab"), DeleteRequest.Object("c"),
                ),
        ):
            print(err)

    @mock.patch('urllib3.PoolManager')
    def test_object_is_iterator(self, mock_connection):
        mock_server = MockConnection()
        mock_connection.return_value = mock_server
        mock_server.mock_add_request(
            MockResponse('POST',
                         'https://localhost:9000/hello?delete=',
                         {'User-Agent': _DEFAULT_USER_AGENT,
                          'Content-Md5': 'Te1kmIjQRNNz70DJjsrD8A=='}, 200,
                         content=b'<Delete/>')
        )
        client = Minio(endpoint='localhost:9000')
        result = client.remove_objects(
            bucket_name='hello',
            objects=itertools.chain(
                (DeleteRequest.Object("Ab"), DeleteRequest.Object("c")),
            ),
        )
        for err in result:
            print(err)

    @mock.patch('urllib3.PoolManager')
    def test_object_name_invalid_in_xml(self, mock_connection):
        # A name with a character XML 1.0 cannot carry is deleted with its
        # own DELETE request, so it does not make the DeleteObjects body
        # malformed for the other objects.
        mock_server = MockConnection()
        mock_connection.return_value = mock_server
        mock_server.mock_add_request(
            MockResponse('DELETE',
                         'https://localhost:9000/hello/bad%01name',
                         {'User-Agent': _DEFAULT_USER_AGENT}, 204)
        )
        mock_server.mock_add_request(
            MockResponse('POST',
                         'https://localhost:9000/hello?delete=',
                         {'User-Agent': _DEFAULT_USER_AGENT}, 200,
                         content=b'<DeleteResult/>')
        )
        bodies = []
        urlopen = mock_server.urlopen

        def record_urlopen(method, url, headers=None, body=None, **kwargs):
            bodies.append(body)
            return urlopen(method, url, headers or {}, **kwargs)

        mock_server.urlopen = record_urlopen
        client = Minio(endpoint='localhost:9000')
        errors = list(client.remove_objects(
            bucket_name="hello",
            objects=[
                DeleteRequest.Object("Ab"),
                DeleteRequest.Object("bad\x01name"),
                DeleteRequest.Object("c"),
            ],
        ))
        self.assertEqual(errors, [])
        self.assertEqual(mock_server.requests, [])
        self.assertIn(b"<Key>Ab</Key>", bodies[-1])
        self.assertIn(b"<Key>c</Key>", bodies[-1])
        self.assertNotIn(b"bad", bodies[-1])

    @mock.patch('urllib3.PoolManager')
    def test_object_name_invalid_in_xml_conditions(self, mock_connection):
        mock_server = MockConnection()
        mock_connection.return_value = mock_server
        mock_server.mock_add_request(
            MockResponse('DELETE',
                         'https://localhost:9000/hello/bad%01name',
                         {'If-Match': 'etag',
                          'x-amz-if-match-size': '0',
                          'x-amz-if-match-last-modified-time':
                              'Thu, 01 Jan 2026 00:00:00 GMT'}, 204)
        )
        client = Minio(endpoint='localhost:9000')
        errors = list(client.remove_objects(
            bucket_name="hello",
            objects=[
                DeleteRequest.Object(
                    "bad\x01name",
                    etag="etag",
                    size=0,
                    last_modified_time=datetime(2026, 1, 1),
                ),
            ],
        ))
        self.assertEqual(errors, [])
        self.assertEqual(mock_server.requests, [])

    @mock.patch('urllib3.PoolManager')
    def test_object_name_invalid_in_xml_dot_segment(self, mock_connection):
        # urllib3 would normalize the path and delete "victim" instead.
        mock_connection.return_value = MockConnection()
        client = Minio(endpoint='localhost:9000')
        errors = list(client.remove_objects(
            bucket_name="hello",
            objects=[DeleteRequest.Object("bad\x01/../victim")],
        ))
        self.assertEqual(len(errors), 1)
        self.assertEqual(errors[0].code, "InvalidArgument")
        self.assertEqual(errors[0].name, "bad\x01/../victim")
