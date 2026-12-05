# Copyright (c) 2026 Riverbed Technology, Inc.
#
# This software is licensed under the terms and conditions of the MIT License
# accompanying the software ("License").  This software is distributed "AS IS"
# as set forth in the License.

"""P-4: what a million-path load spent its CPU and memory on.

Measured in-process (rtload.py, 10 peers x 100k /32s plus a monitor,
2026-12-04), 8.2 CPU seconds and 1.36 GB:

* the cyclic collector: 17 full collections over a table that is all live,
  2.2 s, worst 419 ms -- :mod:`gcpolicy` freezes the table during a load;
* the Global RIB built a ROUTE_BEST payload -- two route dicts and a prefix
  string -- per change for an event bus nobody subscribes to by default;
* the NullSink kept a prefix *string* per route as its key, and the
  Global RIB a (afi, safi, prefix) tuple per route in ``_published``.
"""

import gc
import unittest

from packets.routing.rtengine import gcpolicy
from packets.routing.rtengine.events import (ALL, ROUTE_BEST,
                                             ROUTE_WITHDRAW, EventBus)
from packets.routing.rtengine.fib.sink import NullSink
from packets.routing.rtengine.rib.globalrib import GlobalRib
from packets.routing.rtengine.rib.prefix import parse_prefix
from packets.routing.rtengine.rib.table import Route

PROTO = 2   # any protocol id; distance and metric are what matter here


def _route(text, distance=20, source='src'):
    return Route(parse_prefix(text), PROTO, distance, 0,
                 b'\xc0\x00\x02\x01', source, -1.0)


class WantsTestCase(unittest.TestCase):

    def test_nobody_listening(self):
        bus = EventBus()
        self.assertFalse(bus.wants(ROUTE_BEST))

    def test_a_queue_for_the_event_or_for_all(self):
        bus = EventBus()
        bus.subscribe(ROUTE_WITHDRAW)
        self.assertTrue(bus.wants(ROUTE_WITHDRAW))
        self.assertFalse(bus.wants(ROUTE_BEST))
        bus.subscribe(ALL)
        self.assertTrue(bus.wants(ROUTE_BEST))

    def test_a_callback(self):
        bus = EventBus()
        bus.on(ROUTE_BEST, lambda *a: None)
        self.assertTrue(bus.wants(ROUTE_BEST))

    def test_count_keeps_published_honest(self):
        bus = EventBus()
        bus.count(ROUTE_BEST, 3)
        bus.count(ROUTE_BEST, 0)
        self.assertEqual(bus.published[ROUTE_BEST], 3)


class PublishTestCase(unittest.TestCase):

    def setUp(self):
        self.sink = NullSink()
        self.bus = EventBus()
        self.rib = GlobalRib(sink=self.sink, bus=self.bus)

    def offer(self, *texts):
        for t in texts:
            self.rib.offer(_route(t))
        self.rib.select()

    def test_unsubscribed_changes_are_counted_not_built(self):
        self.offer('192.0.2.0/24', '198.51.100.0/24')
        self.assertEqual(self.bus.published.get(ROUTE_BEST), 2)
        self.assertEqual(self.sink.installed, 2)
        self.assertEqual(self.rib.stats()['published'], 2)

    def test_a_subscriber_still_gets_the_full_payload(self):
        sub = self.bus.subscribe(ROUTE_BEST)
        self.offer('192.0.2.0/24')
        event, payload = sub.get(timeout=1)
        self.assertEqual(event, ROUTE_BEST)
        self.assertEqual(payload['prefix'], '192.0.2.0/24')
        self.assertIsNone(payload['previous'])
        self.assertEqual(payload['route']['prefix'], '192.0.2.0/24')

    def test_withdraw_uses_the_route_that_was_installed(self):
        self.offer('192.0.2.0/24')
        sub = self.bus.subscribe(ROUTE_WITHDRAW)
        self.rib.retract(parse_prefix('192.0.2.0/24'), PROTO, 'src')
        self.rib.select()
        self.assertEqual(self.sink.withdrawn, 1)
        self.assertEqual(self.rib.stats()['published'], 0)
        self.assertEqual(sub.get(timeout=1)[1]['prefix'], '192.0.2.0/24')


class NullSinkKeyTestCase(unittest.TestCase):

    def test_keyed_by_prefix_and_queried_by_text(self):
        sink = NullSink()
        r = _route('192.0.2.0/24')
        sink.install(r)
        self.assertIn(r.prefix, sink.routes)
        self.assertEqual(sink.state_of('192.0.2.0/24'), 'not-installed')
        self.assertEqual(sink.state_of('10.0.0.0/8'), 'none')
        self.assertEqual(sink.state_of('not a prefix'), 'none')
        sink.withdraw(r)
        self.assertEqual(sink.state_of('192.0.2.0/24'), 'none')


class GcPolicyTestCase(unittest.TestCase):

    def setUp(self):
        self.now = [100.0]
        self.policy = gcpolicy.GcPolicy(enabled=True,
                                        clock=lambda: self.now[0])
        self.addCleanup(self.policy.release)
        self.base = self.policy._gen1

    def test_off_does_nothing(self):
        policy = gcpolicy.GcPolicy(enabled=False)
        self.assertIsNone(policy.tick(gen1=10 ** 6))
        self.assertEqual(policy.stats()['frozen-objects'], 0)

    def test_churn_does_not_freeze(self):
        self.assertIsNone(self.policy.tick(gen1=self.base + 1))
        self.assertEqual(self.policy.freezes, 0)

    def test_a_load_freezes_and_its_end_freezes_once_more(self):
        g = self.base + gcpolicy.LOAD_GEN1
        self.assertEqual(self.policy.tick(gen1=g), 'freeze')
        self.assertGreater(gc.get_freeze_count(), 0)
        g = self.policy._gen1
        self.assertEqual(self.policy.tick(gen1=g), 'freeze')
        self.assertIsNone(self.policy.tick(gen1=self.policy._gen1))
        self.assertEqual(self.policy.freezes, 2)

    def test_reconciles_only_when_idle_and_due(self):
        self.policy.tick(gen1=self.base + gcpolicy.LOAD_GEN1)
        self.policy.tick(gen1=self.policy._gen1)
        self.now[0] += gcpolicy.IDLE_BEFORE_RECONCILE + 1
        self.assertIsNone(self.policy.tick(gen1=self.policy._gen1))
        self.now[0] += gcpolicy.RECONCILE_INTERVAL
        self.assertEqual(self.policy.tick(gen1=self.policy._gen1),
                         'reconcile')
        self.assertEqual(self.policy.reconciles, 1)
        # Nothing frozen since: no second reconciliation.
        self.now[0] += gcpolicy.RECONCILE_INTERVAL * 2
        self.assertIsNone(self.policy.tick(gen1=self.policy._gen1))

    def test_young_cyclic_garbage_is_collected_not_frozen(self):
        class Node(object):
            pass
        a, b = Node(), Node()
        a.other, b.other = b, a
        del a, b
        self.policy.tick(gen1=self.base + gcpolicy.LOAD_GEN1)
        self.assertGreaterEqual(self.policy.young_collected, 2)

    def test_release_unfreezes(self):
        self.policy.tick(gen1=self.base + gcpolicy.LOAD_GEN1)
        self.policy.release()
        self.assertEqual(gc.get_freeze_count(), 0)


class EngineWiringTestCase(unittest.TestCase):

    def test_embedded_engine_leaves_the_collector_alone(self):
        from packets.routing.rtengine.engine import Engine
        engine = Engine()
        self.assertFalse(engine.gc_policy.enabled)
        self.assertFalse(engine.health()['gc']['gc-freeze'])

    def test_the_daemon_turns_it_on(self):
        from packets.commands import rtengine as cli
        engine = cli.build_engine({})
        self.assertTrue(engine.gc_policy.enabled)
        engine = cli.build_engine({}, gc_freeze=False)
        self.assertFalse(engine.gc_policy.enabled)


if __name__ == '__main__':
    unittest.main()
