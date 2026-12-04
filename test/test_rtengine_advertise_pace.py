# Copyright (c) 2026 Riverbed Technology, Inc.
#
# This software is licensed under the terms and conditions of the MIT License
# accompanying the software ("License").  This software is distributed "AS IS"
# as set forth in the License.

"""P-1, P-2: what made a large advertisement slow (bgperf2, 2026-12-04).

Profiling rtengine under bgperf2's 1M-path load found the event loop idle
73% of the run and the busy part almost entirely the advertisement pass:

* **P-1** -- ``_advertise_loop`` slept ``ADVERTISE_INTERVAL`` (0.5 s)
  between passes of at most 4096 destinations whatever the backlog, so a
  1M-prefix table took 244 passes and about 170 s, mostly asleep. A pass
  that leaves destinations queued is now followed at once (after one turn
  of the loop); ordinary churn still waits the interval.
* **P-2** -- ``AdjRibOut._outbound_attrs`` rebuilt the outbound attribute
  set for every prefix and every update group, though with no outbound
  policy the answer depends only on the attribute set and the path's
  source. It is now cached per (attribute set, learned-from-a-peer).
"""

import types
import unittest

from test_rtengine_updategroup import NET_A, NET_B, NET_C, PEER_AS, \
    LOCAL_AS, SELECT_CONFIG, FakePeer, attrs, dest, source_ref, spec

from packets.routing.rtengine.plugins.bgp import bestpath
from packets.routing.rtengine.plugins.bgp import plugin as bgp_plugin
from packets.routing.rtengine.plugins.bgp.bestpath import BgpDest, BgpPath
from packets.routing.rtengine.rib.prefix import parse_prefix


def _table(**kwargs):
    peer = FakePeer('192.0.2.1', peer_as=kwargs.get('peer_as', PEER_AS),
                    is_ebgp=kwargs.get('is_ebgp', True))
    return spec(**kwargs).build(peer.peer_ref)


def _path_dest(prefix, attributes, source):
    d = BgpDest(parse_prefix(prefix))
    d.add(BgpPath(attributes, source_ref(), recv_time=100.0, source=source))
    d.reselect(SELECT_CONFIG)
    return d


# ------------------------------------------------------------------- P-2
class TransformCacheTestCase(unittest.TestCase):

    def test_one_transform_per_attribute_set(self):
        table = _table()
        shared = attrs(med=7)
        for prefix in (NET_A, NET_B, NET_C):
            self.assertTrue(table.announce(dest(prefix, shared)))
        self.assertEqual(table.transform_cache_misses, 1)
        self.assertEqual(table.transform_cache_hits, 2)
        table.encode_pending()
        sent = [table.advertised(parse_prefix(p)) for p in (NET_A, NET_B,
                                                            NET_C)]
        self.assertEqual(sent[0], sent[1])
        self.assertEqual(sent[0], sent[2])
        # The eBGP rules were applied: our AS prepended, MED from a peer
        # stripped, next hop rewritten.
        self.assertEqual(sent[0].as_path_list()[0][1][0], LOCAL_AS)
        self.assertFalse(sent[0].has_med())

    def test_cached_result_is_the_uncached_result(self):
        variants = [attrs(), attrs(med=7), attrs(communities=(0xfde80001,)),
                    attrs(as_path=(64600, 3356)), attrs(local_pref=200)]
        for is_ebgp in (True, False):
            for source in (bestpath.SRC_PEER, bestpath.SRC_LOCAL):
                table = _table(is_ebgp=is_ebgp,
                               peer_as=PEER_AS if is_ebgp else LOCAL_AS)
                for a in variants:
                    d = _path_dest(NET_A, a, source)
                    got = table._outbound_attrs(d.prefix, d.best)
                    again = table._outbound_attrs(d.prefix, d.best)
                    fresh = table._transform(d.best, None)
                    self.assertEqual(got, fresh, (is_ebgp, source, a))
                    self.assertIs(again, got)

    def test_peer_and_local_sources_do_not_share_an_entry(self):
        # The eBGP MED rule differs by source, so the two must not collide.
        table = _table()
        a = attrs(med=7)
        from_peer = _path_dest(NET_A, a, bestpath.SRC_PEER)
        local = _path_dest(NET_B, a, bestpath.SRC_LOCAL)
        out_peer = table._outbound_attrs(from_peer.prefix, from_peer.best)
        out_local = table._outbound_attrs(local.prefix, local.best)
        self.assertFalse(out_peer.has_med())
        self.assertTrue(out_local.has_med())

    def test_outbound_policy_bypasses_the_cache(self):
        calls = []

        def apply(prefix, out):
            calls.append(prefix)
            return types.SimpleNamespace(attrs=out)
        policy = types.SimpleNamespace(empty=False, apply=apply)
        table = _table(policy=policy)
        shared = attrs()
        for prefix in (NET_A, NET_B, NET_C):
            table.announce(dest(prefix, shared))
        self.assertEqual(len(calls), 3)
        self.assertEqual(table.transform_cache_hits, 0)
        self.assertEqual(len(table._transform_cache), 0)

    def test_suppression_still_runs_per_path(self):
        # Split horizon depends on where a path came from, not on its
        # attributes: a cached transform must not let it through.
        table = _table()
        shared = attrs()
        self.assertTrue(table.announce(dest(NET_A, shared)))
        back = dest(NET_B, shared, contributor=table.peer)
        self.assertFalse(table.announce(back))


# ------------------------------------------------------------------- P-1
class AdvertisePaceTestCase(unittest.TestCase):
    """The delays _advertise_loop asks for, with the pass stubbed out."""

    def run_loop(self, backlogs):
        plugin = bgp_plugin.BGPPlugin()
        plugin.engine = types.SimpleNamespace(loop=object())
        plugin._started = True
        delays = []
        remaining = list(backlogs)

        async def fake_sleep(loop, delay):
            delays.append(delay)

        passes = []

        def run_pass():
            # Bounded however the loop behaves: a loop that never asks for
            # the backlog must fail this test, not spin forever.
            passes.append(1)
            if len(passes) > len(backlogs):
                plugin._started = False

        plugin.run_pass = run_pass
        plugin.selection_backlog = lambda: remaining.pop(0) if remaining \
            else 0
        saved = bgp_plugin._sleep
        bgp_plugin._sleep = fake_sleep
        try:
            coro = plugin._advertise_loop()
            try:
                while True:
                    coro.send(None)
            except StopIteration:
                pass
        finally:
            bgp_plugin._sleep = saved
        return delays

    def test_a_backlog_is_worked_through_without_the_interval(self):
        delays = self.run_loop([5000, 1000, 0])
        self.assertEqual(delays[:4], [bgp_plugin.ADVERTISE_INTERVAL, 0, 0,
                                      bgp_plugin.ADVERTISE_INTERVAL])

    def test_no_backlog_keeps_the_interval(self):
        delays = self.run_loop([0, 0])
        self.assertEqual(set(delays), {bgp_plugin.ADVERTISE_INTERVAL})


if __name__ == '__main__':
    unittest.main()
