# Copyright (c) 2026 Riverbed Technology, Inc.
#
# This software is licensed under the terms and conditions of the MIT License
# accompanying the software ("License").  This software is distributed "AS IS"
# as set forth in the License.

"""P-3: external peers in different ASes share one update group.

The peer AS used to be part of the update-group key, so every neighbour AS
had a group of its own and every prefix was transformed and encoded once
per neighbour (bgperf2, 2026-12-04: 101 groups of one at 100 peers). The
two rules that depend on which peer is asking -- split horizon and the
eBGP AS-path loop check -- are now applied per member inside the group:
each announcement carries the members it must not reach, and the flush
writes it to the rest. These tests pin what each member actually receives.
"""

import unittest

from test_rtengine_updategroup import AF_V4, NET_A, NET_B, NET_C, \
    FakePeer, attrs, dest, source_ref, spec

from packets.routing.rtengine.plugins.bgp import adjout as adjout_mod
from packets.routing.rtengine.plugins.bgp import wire
from packets.routing.rtengine.plugins.bgp.updategroup import \
    UpdateGroupManager
from packets.routing.rtengine.rib.prefix import parse_prefix

AS_A, AS_B, AS_C = 65010, 65020, 65030


def received(peer):
    """(announced, withdrawn) prefix text sets, from what a peer was sent."""
    ann, wd = set(), set()
    for raw in peer.messages():
        m = wire.decode_update(raw, wire.DecodeCtx())
        ann.update(p.to_str() for p, _ in m.nlri)
        wd.update(p.to_str() for p, _ in m.withdrawn)
    return ann, wd


class SharedGroupTestCase(unittest.TestCase):

    def setUp(self):
        self.manager = UpdateGroupManager()
        self.a = FakePeer('192.0.2.1', peer_as=AS_A)
        self.b = FakePeer('192.0.2.2', peer_as=AS_B)
        self.ga = self.manager.join(self.a, spec(peer_as=AS_A))
        self.gb = self.manager.join(self.b, spec(peer_as=AS_B))

    def send(self, *dests):
        for d in dests:
            self.manager.announce(AF_V4, d)
        self.manager.flush()

    def test_peers_in_different_ases_share_a_group(self):
        self.assertIs(self.ga, self.gb)
        self.assertEqual(len(self.manager), 1)

    def test_an_unrelated_path_is_encoded_once_for_both(self):
        self.send(dest(NET_A, attrs(as_path=(3356,))))
        self.assertEqual(self.a.messages(), self.b.messages())
        self.assertEqual(self.ga.messages, len(self.a.messages()))
        self.assertEqual(received(self.a)[0], {NET_A})

    def test_split_horizon_per_member(self):
        # Learned from A, with A's AS in the path: B gets it, A does not.
        self.send(dest(NET_A, attrs(as_path=(AS_A,)),
                       contributor=self.a.peer_ref))
        self.assertEqual(received(self.a)[0], set())
        self.assertEqual(received(self.b)[0], {NET_A})

    def test_loop_check_per_member(self):
        # Learned elsewhere but carrying B's AS: A gets it, B does not.
        self.send(dest(NET_A, attrs(as_path=(3356, AS_B))))
        self.assertEqual(received(self.a)[0], {NET_A})
        self.assertEqual(received(self.b)[0], set())

    def test_a_path_excluded_for_everyone_is_suppressed(self):
        self.send(dest(NET_A, attrs(as_path=(AS_A, AS_B))))
        self.assertEqual(self.a.messages(), [])
        self.assertEqual(self.b.messages(), [])
        self.assertEqual(
            self.ga.out.stats()['suppressed'][adjout_mod.SUPPRESS_AS_LOOP], 1)

    def test_a_newly_excluded_member_is_told_the_route_is_gone(self):
        self.send(dest(NET_A, attrs(as_path=(3356,))))
        self.assertEqual(received(self.a)[0], {NET_A})
        self.a.sent.clear()
        self.b.sent.clear()
        # The best path now comes from A: A must withdraw what it holds,
        # B gets the new path.
        self.send(dest(NET_A, attrs(as_path=(AS_A,)),
                       contributor=self.a.peer_ref))
        ann_a, wd_a = received(self.a)
        ann_b, wd_b = received(self.b)
        self.assertEqual((ann_a, wd_a), (set(), {NET_A}))
        self.assertEqual((ann_b, wd_b), ({NET_A}, set()))

    def test_a_no_longer_excluded_member_gets_the_route(self):
        self.send(dest(NET_A, attrs(as_path=(AS_A,)),
                       contributor=self.a.peer_ref))
        self.a.sent.clear()
        self.b.sent.clear()
        self.send(dest(NET_A, attrs(as_path=(3356,))))
        self.assertEqual(received(self.a)[0], {NET_A})
        self.assertEqual(received(self.b)[0], {NET_A})

    def test_a_withdrawal_reaches_every_member(self):
        d = dest(NET_A, attrs(as_path=(AS_A,)), contributor=self.a.peer_ref)
        self.send(d)
        self.manager.withdraw(AF_V4, parse_prefix(NET_A))
        self.manager.flush()
        # A never had it; a withdrawal of an unknown prefix is a no-op for
        # it (RFC 4271 s9.1.2). B had it and must lose it.
        self.assertIn(NET_A, received(self.b)[1])

    def test_per_member_views(self):
        self.send(dest(NET_A, attrs(as_path=(AS_A,)),
                       contributor=self.a.peer_ref),
                  dest(NET_B, attrs(as_path=(3356,))))
        out = self.ga.out
        self.assertEqual(sorted(p.to_str() for p, _ in out.entries('192.0.2.1')),
                         [NET_B])
        self.assertEqual(sorted(p.to_str() for p, _ in out.entries('192.0.2.2')),
                         [NET_A, NET_B])
        self.assertEqual(out.excluded(parse_prefix(NET_A)),
                         frozenset(['192.0.2.1']))

    def test_catch_up_leaves_out_what_the_new_member_must_not_have(self):
        self.send(dest(NET_A, attrs(as_path=(AS_C,))),
                  dest(NET_B, attrs(as_path=(3356,))))
        c = FakePeer('192.0.2.3', peer_as=AS_C)
        group = self.manager.join(c, spec(peer_as=AS_C))
        self.assertIs(group, self.ga)
        self.assertEqual(group.catchup(), ['192.0.2.3'])
        group.replay(c)
        self.assertEqual(received(c)[0], {NET_B})

    def test_rejoining_with_the_same_key_owes_nothing(self):
        self.send(dest(NET_A, attrs(as_path=(3356,))))
        self.manager.join(self.a, spec(peer_as=AS_A))
        self.assertEqual(self.ga.catchup(), [])

    def test_a_group_of_one_counts_split_horizon_first(self):
        manager = UpdateGroupManager()
        only = FakePeer('192.0.2.9', peer_as=AS_A)
        group = manager.join(only, spec(peer_as=AS_A))
        manager.announce(AF_V4, dest(NET_C, attrs(as_path=(AS_A,)),
                                     contributor=only.peer_ref))
        manager.flush()
        self.assertEqual(only.messages(), [])
        self.assertEqual(
            group.out.stats()['suppressed'][adjout_mod.SUPPRESS_FROM_PEER], 1)

    def test_as_override_and_loop_check_off_stay_singletons(self):
        manager = UpdateGroupManager()
        x = FakePeer('192.0.2.11', peer_as=AS_A)
        y = FakePeer('192.0.2.12', peer_as=AS_B)
        gx = manager.join(x, spec(peer_as=AS_A, sender_loop_check=False))
        gy = manager.join(y, spec(peer_as=AS_B, sender_loop_check=False))
        self.assertIsNot(gx, gy)


if __name__ == '__main__':
    unittest.main()
