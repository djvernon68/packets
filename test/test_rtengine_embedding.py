# Copyright (c) 2026 Riverbed Technology, Inc.
#
# This software is licensed under the terms and conditions of the MIT License
# accompanying the software ("License").  This software is distributed "AS IS"
# as set forth in the License.

"""rtengine embedded the way ``docs/rtengine.rst`` says to embed it.

An application holds the ``Engine`` object and nothing else: it builds it
with its configuration and plugins in one call, uses it as a context
manager, names the startup file for ``write memory`` and asks the engine to
serve its API. The console script is a thin wrapper over exactly these
calls, so a regression here is one an embedder meets first.

Conventions follow ``test_rtengine_engine.py``: plain ``unittest``, every
engine stopped, no privileged sockets (the BGP plugin is configured without
``listen``, so it binds nothing).
"""

import json
import logging
import os
import shutil
import tempfile
import unittest
import urllib.request

from packets.engine_common.errors import ConfigError, EngineError
from packets.engine_common.persist import load_document
from packets.routing.rtengine.engine import Engine
from packets.routing.rtengine.plugins.bgp.plugin import BGPPlugin

from test_rtengine_engine import FLAT_SCHEMA, RecordingPlugin

try:
    import flask as _flask
except ImportError:                                  # pragma: no cover
    _flask = None

#: The BGP plugin warns at start that, with no ``listen.address``, incoming
#: sessions are refused. That is the configuration these tests want, and
#: the warning would otherwise print in the middle of a green run.
_BGP_LOG = 'packets.routing.rtengine.plugins.bgp.plugin'


def setUpModule():
    logger = logging.getLogger(_BGP_LOG)
    global _bgp_level
    _bgp_level = logger.level
    logger.setLevel(logging.ERROR)


def tearDownModule():
    logging.getLogger(_BGP_LOG).setLevel(_bgp_level)


_bgp_level = logging.NOTSET


def quick_start_document():
    """The document from the embedded quick start in docs/rtengine.rst."""
    return {
        'router': {
            'bgp': {
                '65000': {
                    'router-id': '10.0.0.1',
                    'neighbor': {
                        '10.0.0.2': {
                            'remote-as': 65001,
                            'address-family': {
                                'ipv4': {'unicast': {'activate': True}},
                            },
                        },
                    },
                    'address-family': {
                        'ipv4': {'unicast': {}},
                    },
                },
            },
        },
    }


class ConstructorTestCase(unittest.TestCase):
    """``Engine(config=..., plugins=[...])`` accepts the plugins' sections."""

    def test_quick_start_document_is_accepted(self):
        document = quick_start_document()
        engine = Engine(config=document, plugins=[BGPPlugin()])
        self.assertEqual(0, engine.revision)
        self.assertEqual(document, engine.running_config(redact=False))

    def test_plugin_is_given_its_section(self):
        plugin = RecordingPlugin(schema=FLAT_SCHEMA)
        Engine(config={'router': {'recording': {'v': 7}}}, plugins=[plugin])
        self.assertEqual(1, len(plugin.prepared))
        self.assertEqual(1, len(plugin.committed))
        section, changes = plugin.committed[0]
        self.assertEqual({'v': 7}, section)
        self.assertTrue(changes)

    def test_plugin_without_a_section_is_not_called(self):
        plugin = RecordingPlugin(schema=FLAT_SCHEMA)
        Engine(config={'ip': {'route': {'install': False}}}, plugins=[plugin])
        self.assertEqual([], plugin.prepared)
        self.assertEqual([], plugin.committed)

    def test_plugin_refusal_fails_the_constructor(self):
        plugin = RecordingPlugin(schema=FLAT_SCHEMA)
        plugin.fail_prepare = True
        with self.assertRaises(ConfigError):
            Engine(config={'router': {'recording': {'v': 7}}},
                   plugins=[plugin])
        self.assertEqual([], plugin.committed)

    def test_section_of_an_absent_plugin_is_still_refused(self):
        with self.assertRaises(ConfigError):
            Engine(config=quick_start_document())

    def test_invalid_plugin_section_is_refused(self):
        with self.assertRaises(ConfigError):
            Engine(config={'router': {'recording': {'v': 1000}}},
                   plugins=[RecordingPlugin(schema=FLAT_SCHEMA)])


class ContextManagerTestCase(unittest.TestCase):
    """``with Engine(...) as engine:`` starts and stops it."""

    def test_starts_and_stops(self):
        engine = Engine(config=quick_start_document(), plugins=[BGPPlugin()])
        with engine as entered:
            self.assertIs(engine, entered)
            self.assertTrue(engine.is_running())
            self.assertIn('bgp', [p.name for p in engine.plugins()])
        self.assertFalse(engine.is_running())

    def test_stops_when_the_block_raises(self):
        engine = Engine()
        with self.assertRaises(RuntimeError):
            with engine:
                raise RuntimeError('boom')
        self.assertFalse(engine.is_running())

    def test_already_running_engine_is_not_restarted(self):
        engine = Engine().start()
        try:
            with engine:
                self.assertTrue(engine.is_running())
        finally:
            engine.stop()
        self.assertFalse(engine.is_running())


class StartupFileTestCase(unittest.TestCase):
    """``attach_config_file`` and ``write_memory`` on an embedded engine."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='rtengine-embed-')
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.path = os.path.join(self.tmp, 'rtengine.json')
        with open(self.path, 'w') as handle:
            json.dump(quick_start_document(), handle)

    def test_write_memory_round_trip(self):
        document = load_document(self.path)
        with Engine(config=document, plugins=[BGPPlugin()]) as engine:
            engine.attach_config_file(self.path)
            self.assertFalse(engine.unsaved_changes())
            engine.configure(('ip', 'route', 'install'), False)
            self.assertTrue(engine.unsaved_changes())
            result = engine.write_memory()
            self.assertEqual(engine.revision, result['saved-revision'])
            self.assertFalse(engine.unsaved_changes())
        saved = load_document(self.path)
        self.assertFalse(saved['ip']['route']['install'])
        self.assertEqual(quick_start_document()['router'], saved['router'])

    def test_autosave_without_a_file_is_refused(self):
        engine = Engine(config={'api': {'autosave': True}})
        with self.assertRaises(ConfigError):
            engine.attach_config_file(None)


@unittest.skipUnless(_flask is not None, 'the REST API needs Flask')
class ServeApiTestCase(unittest.TestCase):
    """``engine.serve_api()`` serves rtengine's API and stops with it."""

    def get(self, server, path):
        with urllib.request.urlopen(server.url + path, timeout=5) as reply:
            return reply.status, json.loads(reply.read().decode('utf-8'))

    def test_serves_and_stops_with_the_engine(self):
        engine = Engine(config=quick_start_document(), plugins=[BGPPlugin()])
        with engine:
            server = engine.serve_api(bind='127.0.0.1:0')
            self.assertIs(server, engine.api_server)
            status, body = self.get(server, '/engine/status')
            self.assertEqual(200, status)
            self.assertEqual('rtengine', body['name'])
            status, body = self.get(server, '/engine/plugins')
            self.assertEqual(['bgp'], [p['name'] for p in body['plugins']])
        self.assertFalse(server.is_running())
        self.assertIsNone(engine.api_server)

    def test_second_server_is_refused(self):
        with Engine() as engine:
            engine.serve_api(bind='127.0.0.1:0')
            with self.assertRaises(EngineError):
                engine.serve_api(bind='127.0.0.1:0')

    def test_unstarted_server_binds_nothing(self):
        with Engine() as engine:
            server = engine.serve_api(bind='127.0.0.1:0', start=False)
            self.assertFalse(server.is_running())
            server.start()
            self.assertTrue(server.is_running())
        self.assertFalse(server.is_running())

    def test_exposed_bind_without_auth_is_refused(self):
        engine = Engine()
        with self.assertRaises(ConfigError):
            engine.serve_api(bind='0.0.0.0:0', start=False)
        self.assertIsNone(engine.api_server)


if __name__ == '__main__':
    unittest.main()
