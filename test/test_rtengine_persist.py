#!/usr/bin/env python

# Copyright (c) 2026 Riverbed Technology, Inc.
#
# This software is licensed under the terms and conditions of the MIT License
# accompanying the software ("License").  This software is distributed "AS IS"
# as set forth in the License.

"""Saving the running configuration: write memory, autosave, startup-config.

Before 2.4.7 the engine read ``--config`` once and never wrote it, so every
change made over REST was lost at the next restart, silently, and the
revision counter started again at 1. These tests pin the fix at each layer:

  * the file: written atomically and mode 0600, an interrupted write leaves
    the old file, and only JSON is read;
  * the engine: ``write_memory``, ``unsaved_changes``, autosave, and a
    failed autosave that keeps the change;
  * the API: ``/write-memory`` and its IOS alias, ``/startup-config``
    redacted, ``config`` in ``/engine/status``, ``saved`` on a change;
  * the daemon: a change survives a restart once saved, is lost (with a
    warning) when it is not, and an ETag from before the restart is 412.
"""

import json
import os
import shutil
import signal
import stat
import tempfile
import unittest
from unittest import mock

from packets.routing.rtengine import persist
from packets.routing.rtengine.engine import Engine
from packets.routing.rtengine.errors import ConfigError, ConflictError
from packets.routing.rtengine.persist import ConfigFile

try:
    import flask as _flask
except ImportError:                                  # pragma: no cover
    _flask = None

if _flask is not None:
    from packets.routing.rtengine.api.app import create_app

from test_rtengine_cli import CommandFixture

TOKEN = 's3cret-token-0123456789abcdef'

PREFIX_LIST = [{'seq': 5, 'action': 'permit', 'prefix': '192.0.2.0/24'}]


class TempDirFixture(unittest.TestCase):

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix='rtengine-persist-')
        self.addCleanup(shutil.rmtree, self.tmpdir, True)

    def path(self, name='rtengine.json'):
        return os.path.join(self.tmpdir, name)

    def write(self, document, name='rtengine.json'):
        path = self.path(name)
        with open(path, 'w') as handle:
            json.dump(document, handle)
        return path

    def read(self, path):
        with open(path) as handle:
            return json.load(handle)

    def make_engine(self, document=None, autosave=False):
        """An engine loaded from a startup file, the way the command does."""
        document = document if document is not None else {
            'ip': {'prefix-list': {'STARTUP': PREFIX_LIST}}}
        path = self.write(document)
        engine = Engine(name='persist-test')
        self.addCleanup(engine.stop)
        engine.replace_config(persist.load_document(path))
        engine.config_file = ConfigFile(path, saved_revision=engine.revision,
                                        autosave=autosave)
        return engine, path


class FileTestCase(TempDirFixture):
    """persist.write_document and persist.load_document."""

    def test_write_is_json_and_owner_only(self):
        path = self.path()
        persist.write_document(path, {'b': 1, 'a': {'c': [1, 2]}})
        self.assertEqual({'b': 1, 'a': {'c': [1, 2]}}, self.read(path))
        self.assertEqual(0o600, stat.S_IMODE(os.stat(path).st_mode))

    def test_write_replaces_a_wider_mode(self):
        """The saved file holds secrets, so a 0644 original becomes 0600."""
        path = self.write({})
        os.chmod(path, 0o644)
        persist.write_document(path, {'x': 1})
        self.assertEqual(0o600, stat.S_IMODE(os.stat(path).st_mode))

    def test_interrupted_write_leaves_the_old_file(self):
        """A failure before the rename changes nothing and leaves no temp."""
        path = self.write({'old': True})
        with mock.patch.object(persist.os, 'replace',
                               side_effect=OSError('simulated crash')):
            with self.assertRaises(OSError):
                persist.write_document(path, {'new': True})
        self.assertEqual({'old': True}, self.read(path))
        self.assertEqual(['rtengine.json'], os.listdir(self.tmpdir))

    def test_failed_write_to_a_missing_directory_raises(self):
        with self.assertRaises(OSError):
            persist.write_document(os.path.join(self.tmpdir, 'no', 'x.json'),
                                   {})

    def test_load_reads_json(self):
        path = self.write({'ip': {}})
        self.assertEqual({'ip': {}}, persist.load_document(path))

    def test_load_refuses_yaml(self):
        """YAML was dropped in 2.4.7; the error says the file must be JSON."""
        path = self.path('rtengine.yaml')
        with open(path, 'w') as handle:
            handle.write('ip:\n  prefix-list: {}\n')
        with self.assertRaises(ConfigError) as caught:
            persist.load_document(path)
        self.assertIn('must be a JSON document', caught.exception.detail)
        self.assertIn('line 1', caught.exception.detail)

    def test_load_refuses_a_non_mapping(self):
        path = self.write([1, 2])
        with self.assertRaises(ConfigError):
            persist.load_document(path)

    def test_load_refuses_null(self):
        path = self.write(None)
        with self.assertRaises(ConfigError):
            persist.load_document(path)


class EngineTestCase(TempDirFixture):
    """Engine.write_memory, unsaved_changes, autosave, startup_config."""

    def test_freshly_loaded_engine_has_nothing_unsaved(self):
        engine, _ = self.make_engine()
        self.assertFalse(engine.unsaved_changes())
        self.assertEqual(engine.revision,
                         engine.status()['config']['saved-revision'])

    def test_change_is_unsaved_until_write_memory(self):
        engine, path = self.make_engine()
        engine.configure(('ip', 'prefix-list', 'PL1'), PREFIX_LIST)
        self.assertTrue(engine.unsaved_changes())
        self.assertNotIn('PL1', self.read(path)['ip']['prefix-list'])

        result = engine.write_memory()
        self.assertEqual(engine.revision, result['revision'])
        self.assertEqual(engine.revision, result['saved-revision'])
        self.assertEqual(os.path.abspath(path), result['file'])
        self.assertFalse(engine.unsaved_changes())
        self.assertIn('PL1', self.read(path)['ip']['prefix-list'])

    def test_saved_file_keeps_real_secrets(self):
        """The file is what a restart loads, so it must not hold
        ``"<redacted>"``; the API redacts it when showing it."""
        engine, path = self.make_engine()
        engine.configure(('api', 'auth', 'token'), TOKEN)
        engine.write_memory()
        self.assertEqual(TOKEN, self.read(path)['api']['auth']['token'])
        self.assertEqual('<redacted>',
                         engine.startup_config()['api']['auth']['token'])
        self.assertEqual(TOKEN, engine.startup_config(redact=False)[
            'api']['auth']['token'])

    def test_saved_file_loads_back_as_the_same_document(self):
        engine, path = self.make_engine()
        engine.configure(('ip', 'prefix-list', 'PL1'), PREFIX_LIST)
        engine.write_memory()
        again = Engine(name='persist-restart')
        self.addCleanup(again.stop)
        again.replace_config(persist.load_document(path))
        self.assertEqual(engine.running_config(redact=False),
                         again.running_config(redact=False))
        self.assertNotEqual(engine.start_id, again.start_id)

    def test_write_memory_without_a_file_is_a_conflict(self):
        engine = Engine(name='persist-nofile')
        self.addCleanup(engine.stop)
        with self.assertRaises(ConflictError):
            engine.write_memory()
        with self.assertRaises(ConflictError):
            engine.startup_config()
        self.assertFalse(engine.unsaved_changes())
        self.assertIsNone(engine.status()['config'])

    def test_autosave_saves_each_commit(self):
        engine, path = self.make_engine(autosave=True)
        engine.configure(('ip', 'prefix-list', 'PL1'), PREFIX_LIST)
        self.assertFalse(engine.unsaved_changes())
        self.assertIn('PL1', self.read(path)['ip']['prefix-list'])
        engine.unconfigure(('ip', 'prefix-list', 'PL1'))
        self.assertNotIn('PL1', self.read(path)['ip']['prefix-list'])

    def test_failed_autosave_keeps_the_change(self):
        """A full disk must not turn into a routing change being undone."""
        engine, path = self.make_engine(autosave=True)
        with mock.patch.object(persist, 'write_document',
                               side_effect=OSError('disk full')):
            revision = engine.configure(('ip', 'prefix-list', 'PL1'),
                                        PREFIX_LIST)
        self.assertEqual(revision, engine.revision)
        self.assertIn('PL1',
                      engine.running_config()['ip']['prefix-list'])
        self.assertTrue(engine.unsaved_changes())
        self.assertIn('disk full', engine.config_file.last_error)
        self.assertNotIn('PL1', self.read(path)['ip']['prefix-list'])
        status = engine.status()['config']
        self.assertTrue(status['unsaved'])
        self.assertIn('disk full', status['last-save-error'])

    def test_no_op_does_not_autosave(self):
        engine, path = self.make_engine(autosave=True)
        before = os.stat(path).st_mtime_ns
        engine.configure(('ip', 'prefix-list', 'STARTUP'), PREFIX_LIST)
        self.assertEqual(before, os.stat(path).st_mtime_ns)


@unittest.skipUnless(_flask is not None, 'the REST API needs Flask')
class ApiTestCase(TempDirFixture):
    """/write-memory, /copy/running-config/startup-config, /startup-config."""

    def client(self, engine):
        engine.start()
        app = create_app(engine, api_config={})
        app.config['PROPAGATE_EXCEPTIONS'] = False
        return app.test_client()

    def put(self, client, url, value, **kwargs):
        return client.put(url, data=json.dumps(value),
                          content_type='application/json', **kwargs)

    def test_write_memory_and_its_alias(self):
        engine, path = self.make_engine()
        client = self.client(engine)
        for url in ('/api/v1/write-memory',
                    '/api/v1/copy/running-config/startup-config'):
            self.assertEqual(200, self.put(
                client, '/api/v1/ip/prefix-list/PL1',
                [{'seq': len(url), 'action': 'permit',
                  'prefix': '10.0.0.0/8'}]).status_code)
            response = client.post(url)
            self.assertEqual(200, response.status_code, response.data)
            body = json.loads(response.data)
            self.assertEqual(engine.revision, body['saved-revision'])
            self.assertEqual('"%s-%d"' % (engine.start_id, engine.revision),
                             response.headers['ETag'])
            self.assertEqual(
                len(url),
                self.read(path)['ip']['prefix-list']['PL1'][0]['seq'])

    def test_write_memory_without_a_file_is_409(self):
        engine = Engine(name='persist-api-nofile')
        self.addCleanup(engine.stop)
        client = self.client(engine)
        response = client.post('/api/v1/write-memory')
        self.assertEqual(409, response.status_code)
        self.assertEqual('Conflict', json.loads(response.data)['error'])
        self.assertEqual(409, client.get('/api/v1/startup-config').status_code)

    def test_startup_config_is_redacted(self):
        engine, _ = self.make_engine()
        engine.configure(('api', 'auth', 'token'), TOKEN)
        engine.write_memory()
        client = self.client(engine)
        headers = {'Authorization': 'Bearer ' + TOKEN}
        response = client.get('/api/v1/startup-config', headers=headers)
        self.assertEqual(200, response.status_code)
        self.assertNotIn(TOKEN, response.data.decode('utf-8'))
        self.assertEqual('<redacted>',
                         json.loads(response.data)['api']['auth']['token'])

    def test_status_reports_unsaved_changes(self):
        engine, path = self.make_engine()
        client = self.client(engine)
        self.put(client, '/api/v1/ip/prefix-list/PL1', PREFIX_LIST)
        config = json.loads(client.get('/api/v1/engine/status').data)['config']
        self.assertTrue(config['unsaved'])
        self.assertEqual(os.path.abspath(path), config['file'])
        self.assertFalse(config['autosave'])
        client.post('/api/v1/write-memory')
        config = json.loads(client.get('/api/v1/engine/status').data)['config']
        self.assertFalse(config['unsaved'])

    def test_change_reports_saved_under_autosave(self):
        engine, _ = self.make_engine(autosave=True)
        client = self.client(engine)
        body = json.loads(self.put(client, '/api/v1/ip/prefix-list/PL1',
                                   PREFIX_LIST).data)
        self.assertTrue(body['saved'])
        with mock.patch.object(persist, 'write_document',
                               side_effect=OSError('disk full')):
            response = self.put(client, '/api/v1/ip/prefix-list/PL2',
                                PREFIX_LIST)
        self.assertEqual(200, response.status_code)
        body = json.loads(response.data)
        self.assertFalse(body['saved'])
        self.assertIn('disk full', body['save-error'])

    def test_no_saved_key_without_autosave(self):
        engine, _ = self.make_engine()
        client = self.client(engine)
        body = json.loads(self.put(client, '/api/v1/ip/prefix-list/PL1',
                                   PREFIX_LIST).data)
        self.assertNotIn('saved', body)


@unittest.skipUnless(_flask is not None, 'the REST API needs Flask')
class DaemonTestCase(CommandFixture):
    """The alma10 reproduction, as a test: restart with and without saving."""

    def request(self, method, url, body=None, headers=None):
        from urllib.error import HTTPError
        from urllib.request import Request, urlopen
        data = json.dumps(body).encode() if body is not None else None
        request = Request(url, data=data, method=method, headers=dict(
            headers or {}, **{'Content-Type': 'application/json'}))
        try:
            response = urlopen(request, timeout=10)
        except HTTPError as exc:
            return exc.code, json.loads(exc.read()), exc.headers
        return response.status, json.loads(response.read()), response.headers

    def start(self, path):
        return self.start_child(['--config', path, '--bind', '127.0.0.1:0'])

    def stop(self, child):
        child.send_signal(signal.SIGTERM)
        self.assertEqual(0, child.wait(timeout=20))

    def test_unsaved_change_is_lost_with_a_warning_and_saved_one_survives(self):
        path = self.write_document(
            {'ip': {'prefix-list': {'STARTUP': PREFIX_LIST}}})
        with open(path, 'rb') as handle:
            original = handle.read()
        pl1 = [{'seq': 5, 'action': 'permit', 'prefix': '10.0.0.0/8'}]

        # Run 1: change, do not save, stop.
        child, url, log = self.start(path)
        status, _, headers = self.request('GET', url + '/running-config')
        old_etag = headers['ETag']
        status, _, _ = self.request('PUT', url + '/ip/prefix-list/PL1', pl1)
        self.assertEqual(200, status)
        self.stop(child)
        self.assertIn('was never saved', self.read(log))
        with open(path, 'rb') as handle:
            self.assertEqual(original, handle.read())

        # Run 2: the change is gone, and run 1's ETag is stale.
        child, url, _ = self.start(path)
        status, _, _ = self.request('GET', url + '/ip/prefix-list/PL1')
        self.assertEqual(404, status)
        status, body, _ = self.request('PUT', url + '/ip/prefix-list/PL1',
                                       pl1, headers={'If-Match': old_etag})
        self.assertEqual(412, status, body)
        # Now change and save.
        status, _, _ = self.request('PUT', url + '/ip/prefix-list/PL1', pl1)
        self.assertEqual(200, status)
        status, body, _ = self.request('POST', url + '/write-memory')
        self.assertEqual(200, status, body)
        self.stop(child)

        # Run 3: the saved change is there.
        child, url, log = self.start(path)
        status, body, _ = self.request('GET', url + '/ip/prefix-list/PL1')
        self.assertEqual(200, status)
        self.assertEqual(pl1, body)
        self.stop(child)
        self.assertNotIn('was never saved', self.read(log))

    def test_autosave_needs_a_config_file(self):
        status, output = self.run_command(['--autosave', '--check',
                                           '--no-api'])
        self.assertEqual(2, status)
        self.assertIn('autosave needs a startup file', output)

    def test_yaml_config_is_refused(self):
        path = os.path.join(self.tmpdir, 'rtengine.yaml')
        with open(path, 'w') as handle:
            handle.write('ip:\n  prefix-list: {}\n')
        status, output = self.run_command(['--config', path, '--check',
                                           '--no-api'])
        self.assertEqual(2, status)
        self.assertIn('must be a JSON document', output)


if __name__ == '__main__':
    unittest.main()
