# Copyright (c) 2026 Riverbed Technology, Inc.
#
# This software is licensed under the terms and conditions of the MIT License
# accompanying the software ("License").  This software is distributed "AS IS"
# as set forth in the License.

"""U-1 .. U-8: defects the 2026-12-04 interoperability and conformance run found.

That run peered rtengine with BIRD, FRR, GoBGP and ExaBGP, drove it through
the UNH-IOL BGP-4 Operations Test Suite (rev 3.7) procedures with the raw
speaker, and loaded it with bgperf2. Each class here pins one finding, and
each live test drives the engine the way a peer does -- through
:mod:`rtengine_rawspeaker`, which shares no code with rtengine's codec.

* **U-1** -- ``Framer.next_message`` resized its buffer while a typed
  memoryview of it was alive. Any burst that left a partial message behind
  64 KB of consumed bytes raised ``BufferError`` in the session task, and
  the hold timer then killed the session (bgperf2: 100 peers and 1M paths).
* **U-2** -- an UPDATE before Established was decoded and applied: in
  OpenConfirm its routes were installed, in OpenSent applying it raised.
  RFC 4271 s8.2.2 requires a Finite State Machine Error (UNH 2.4, 2.5).
* **U-3** -- no inbound NEXT_HOP or NLRI semantic checks: a multicast or
  unspecified next hop, the router's own address, and a multicast prefix
  were all installed (UNH 3.6, 3.8; RFC 4271 s6.3).
* **U-4** -- a duplicate attribute withdrew the route; RFC 7606 s3(g) keeps
  the first and processes the UPDATE (UNH 3.9).
* **U-5** -- every UPDATE reset was 3/1 with no Data; an unrecognised
  well-known attribute is 3/2 with the attribute as Data (UNH 3.4).
* **U-6** -- FSM errors used subcode 0; RFC 6608 gives 1, 2 and 3.
* **U-7** -- without ``listen.address`` there is no listener at all, and
  nothing said so.
* **U-8** -- IPv6 peer addresses were printed uncompressed in show output.
"""

import logging
import socket
import struct
import time
import unittest

import rtengine_rawspeaker as raw
from test_rtengine_fsm import Session
from test_rtengine_session_notify import LOOPBACK, LiveFixture

from packets.routing.rtengine import Engine
from packets.routing.rtengine.plugins.bgp import errors
from packets.routing.rtengine.plugins.bgp import fsm as fsm_mod
from packets.routing.rtengine.plugins.bgp import peer as peer_mod
from packets.routing.rtengine.plugins.bgp import plugin as bgp_plugin
from packets.routing.rtengine.plugins.bgp import wire
from packets.routing.rtengine.plugins.bgp.bestpath import PeerRef
from packets.routing.rtengine.rib.prefix import parse_prefix

NLRI_198 = b'\x18\xc6\x33\x64'                 # 198.51.100.0/24
NLRI_MCAST = b'\x20\xe0\x00\x00\x05'           # 224.0.0.5/32


def attrs(next_hop=LOOPBACK, origin=None):
    return ((origin if origin is not None else raw.origin_igp()) +
            raw.as_path(65005) + raw.next_hop(next_hop))


class LiveCase(LiveFixture):
    """LiveFixture plus the questions these tests ask of the engine."""

    def routes(self):
        doc = self.engine.show('ip', 'bgp')
        return {r['prefix']: r for r in doc.get('routes', [])
                if 'status' not in r}

    def neighbor(self):
        return self.engine.show('ip', 'bgp', 'neighbors',
                                LOOPBACK)['neighbor']

    def stays_up(self, s, secs=1.5):
        """Nothing ends the session for a while; return what arrived."""
        got = s.read(secs)
        self.assertFalse(any(m[0] in (raw.NOTIFICATION, raw.EOF, raw.RESET)
                             for m in got),
                         'the session ended: %s' % raw.describe(got))
        self.assertEqual(self.session.state, fsm_mod.ESTABLISHED)
        return got


# ------------------------------------------------------------------- U-1
class FramerResizeTestCase(unittest.TestCase):
    """U-1: no BufferError when a partial message follows 64 KB of data."""

    def test_partial_message_after_a_large_consumed_prefix(self):
        f = wire.Framer()
        keepalives = raw.keepalive() * 3500            # 66,500 bytes
        update = raw.update(attrs=attrs(), nlri=NLRI_198)
        f.feed(keepalives + update[:30])                # header, part body
        got = []
        item = f.next_message()                         # raised BufferError
        while item is not None:
            got.append(item[0])
            item = f.next_message()
        self.assertEqual(len(got), 3500)
        self.assertFalse(f.failed)
        f.feed(update[30:])
        item = f.next_message()
        self.assertEqual(item, (wire.UPDATE, update))

    def test_partial_header_after_a_large_consumed_prefix(self):
        f = wire.Framer()
        f.feed(raw.keepalive() * 3500 + raw.keepalive()[:10])
        n = 0
        while f.next_message() is not None:
            n += 1
        self.assertEqual(n, 3500)
        f.feed(raw.keepalive()[10:])
        self.assertEqual(f.next_message()[0], wire.KEEPALIVE)


# ------------------------------------------------------------------- U-2/6
class FsmStateErrorTestCase(unittest.TestCase):
    """U-2, U-6: the FSM's answer to a message in the wrong state."""

    def open_sent(self):
        s = Session()
        s.event(fsm_mod.EV_MANUAL_START)
        s.event(fsm_mod.EV_TCP_CR_ACKED)
        self.assertEqual(s.state, fsm_mod.OPEN_SENT)
        return s

    def test_update_in_opensent_is_fsm_error_1(self):
        s = self.open_sent()
        actions = s.event(fsm_mod.EV_UPDATE_MSG)
        self.assertEqual(actions[0], ('send-notify', (
            errors.NOTIFY_FSM, errors.FSM_UNEXPECTED_IN_OPENSENT, b'')))
        self.assertEqual(s.state, fsm_mod.IDLE)

    def test_keepalive_in_opensent_is_fsm_error_1(self):
        s = self.open_sent()
        actions = s.event(fsm_mod.EV_KEEPALIVE_MSG)
        self.assertEqual(actions[0][1][:2], (
            errors.NOTIFY_FSM, errors.FSM_UNEXPECTED_IN_OPENSENT))
        self.assertEqual(s.state, fsm_mod.IDLE)

    def test_update_in_openconfirm_is_fsm_error_2(self):
        s = self.open_sent()
        s.event(fsm_mod.EV_BGP_OPEN, hold_time=90, router_id=0x02020202,
                peer_as=65001)
        self.assertEqual(s.state, fsm_mod.OPEN_CONFIRM)
        actions = s.event(fsm_mod.EV_UPDATE_MSG)
        self.assertEqual(actions[0], ('send-notify', (
            errors.NOTIFY_FSM, errors.FSM_UNEXPECTED_IN_OPENCONFIRM, b'')))
        self.assertEqual(s.state, fsm_mod.IDLE)

    def test_subcode_names(self):
        self.assertEqual(errors.notify_name(5, 3), 'Finite State Machine '
                         'Error/Receive Unexpected Message in Established '
                         'State')


class LiveStateErrorTestCase(LiveCase):
    """U-2: on the wire, and with nothing installed."""

    def test_update_in_openconfirm_draws_5_2_and_installs_nothing(self):
        self.start_engine()
        s = self.speaker().connect(LOOPBACK, self.listen_port)
        s.send_open(hold=3)
        s.read(3, until=raw.OPEN)
        s.send(raw.update(attrs=attrs(), nlri=NLRI_198))
        s.expect_notification(errors.NOTIFY_FSM,
                              errors.FSM_UNEXPECTED_IN_OPENCONFIRM)
        self.assertNotIn('198.51.100.0/24', self.routes())

    def test_update_in_opensent_draws_5_1_and_raises_nothing(self):
        self.start_engine()
        log = logging.getLogger(peer_mod.__name__)
        with self.assertNoLogs(log, logging.ERROR):
            s = self.speaker().connect(LOOPBACK, self.listen_port)
            s.read(3, until=raw.OPEN)
            s.send(raw.update(attrs=attrs(), nlri=NLRI_198))
            s.expect_notification(errors.NOTIFY_FSM,
                                  errors.FSM_UNEXPECTED_IN_OPENSENT)
        self.assertNotIn('198.51.100.0/24', self.routes())

    def test_open_in_established_draws_5_3(self):
        s = self.established_speaker()
        s.send_open(hold=3)
        s.expect_notification(errors.NOTIFY_FSM,
                              errors.FSM_UNEXPECTED_IN_ESTABLISHED)


# ------------------------------------------------------------------- U-3
class MartianHelperTestCase(unittest.TestCase):
    """U-3: what counts as an unusable next hop or prefix."""

    def nh(self, text, local='10.0.0.10', peer='10.0.0.1'):
        fam = socket.AF_INET6 if ':' in text else socket.AF_INET
        return peer_mod._martian_nexthop(socket.inet_pton(fam, text),
                                         local, peer)

    def test_refused_next_hops(self):
        for bad in ('0.0.0.0', '224.0.0.5', '239.1.2.3', '240.0.0.1',
                    '255.255.255.255', '10.0.0.10', '::', 'ff02::1'):
            self.assertIsNotNone(
                self.nh(bad) if ':' not in bad else
                self.nh(bad, local='2001:db8::a', peer='2001:db8::1'), bad)
        self.assertIsNotNone(self.nh('2001:db8::a', local='2001:db8::a',
                                     peer='2001:db8::1'))

    def test_usable_next_hops(self):
        for good in ('10.0.0.1', '192.0.2.99', '223.255.255.254'):
            self.assertIsNone(self.nh(good), good)
        # A loopback lab: local, peer and next hop are all 127.0.0.1.
        self.assertIsNone(self.nh('127.0.0.1', local='127.0.0.1',
                                  peer='127.0.0.1'))

    def test_prefix_filter(self):
        entries = [(parse_prefix(text), 0) for text in (
            '0.0.0.0/0', '198.51.100.0/24', '223.255.255.0/24', '192.0.0.0/2',
            '224.0.0.5/32', '239.0.0.0/8', '240.0.0.0/4', '224.0.0.0/3',
            '2001:db8::/32', 'ff02::/16', '::/0')]
        dropped = peer_mod._drop_martian_prefixes(entries)
        kept = sorted(p.to_str() for p, _ in entries)
        self.assertEqual(dropped, 5)
        self.assertEqual(kept, sorted(['0.0.0.0/0', '198.51.100.0/24',
                                       '223.255.255.0/24', '192.0.0.0/2',
                                       '2001:db8::/32', '::/0']))


class LiveMartianTestCase(LiveCase):
    """U-3 on the wire: ignored, counted, the session kept."""

    def test_multicast_next_hop_withdraws_and_keeps_the_session(self):
        s = self.established_speaker()
        s.send(raw.update(attrs=attrs(next_hop='224.0.0.5'), nlri=NLRI_198))
        self.stays_up(s)
        self.assertNotIn('198.51.100.0/24', self.routes())
        reasons = [e['reason'] for e in
                   self.neighbor()['errors']['attributes']]
        self.assertIn(errors.REASON_VALUE, reasons)

    def test_unspecified_next_hop_withdraws(self):
        s = self.established_speaker()
        s.send(raw.update(attrs=attrs(next_hop='0.0.0.0'), nlri=NLRI_198))
        self.stays_up(s)
        self.assertNotIn('198.51.100.0/24', self.routes())

    def test_multicast_prefix_is_ignored_alone(self):
        s = self.established_speaker()
        s.send(raw.update(attrs=attrs(), nlri=NLRI_198 + NLRI_MCAST))
        self.stays_up(s)
        self.wait_until(lambda: '198.51.100.0/24' in self.routes(),
                        'the unicast prefix being installed')
        self.assertNotIn('224.0.0.5/32', self.routes())
        self.assertEqual(self.neighbor()['nlri-martian'], 1)


# ------------------------------------------------------------------- U-4
class LiveDuplicateAttributeTestCase(LiveCase):
    """U-4: the first ORIGIN is kept and the route installed."""

    def test_duplicate_origin_keeps_the_first(self):
        s = self.established_speaker()
        dup = raw.origin_igp() + raw.attr(0x40, 1, b'\x02')
        s.send(raw.update(attrs=attrs(origin=dup), nlri=NLRI_198))
        self.stays_up(s)
        self.wait_until(lambda: '198.51.100.0/24' in self.routes(),
                        'the route being installed')
        self.assertEqual(self.routes()['198.51.100.0/24']['origin'], 'igp')


# ------------------------------------------------------------------- U-5
class LiveUnrecognisedWellKnownTestCase(LiveCase):
    """U-5: 3/2 with the attribute in the Data field."""

    def test_unrecognised_well_known_is_3_2_with_data(self):
        s = self.established_speaker()
        bad = raw.attr(0x40, 11, b'\x00\x01')
        s.send(raw.update(attrs=attrs() + bad, nlri=NLRI_198))
        code, sub, data = s.expect_notification(
            errors.NOTIFY_UPDATE, errors.UPD_UNRECOGNIZED_WELLKNOWN_ATTR)
        self.assertEqual(data, bad)

    def test_extended_length_attribute_data_is_whole(self):
        s = self.established_speaker()
        bad = raw.attr(0x50, 11, b'\xaa' * 300)
        s.send(raw.update(attrs=attrs() + bad, nlri=NLRI_198))
        _, _, data = s.expect_notification(
            errors.NOTIFY_UPDATE, errors.UPD_UNRECOGNIZED_WELLKNOWN_ATTR)
        self.assertEqual(data, bad)


# ------------------------------------------------------------------- U-7
class NoListenerWarningTestCase(unittest.TestCase):
    """U-7: a missing listen.address is said out loud at start."""

    def test_warning_names_passive_neighbours(self):
        engine = Engine(name='nolisten', plugins=[bgp_plugin.BGPPlugin()])
        self.addCleanup(engine.stop)
        engine.replace_config({'router': {'bgp': {'65001': {
            'router-id': '10.0.0.9',
            'neighbor': {'192.0.2.1': {'remote-as': 65002, 'passive': True}},
        }}}})
        log = logging.getLogger(bgp_plugin.__name__)
        with self.assertLogs(log, logging.WARNING) as cm:
            engine.start()
        text = '\n'.join(cm.output)
        self.assertIn('no listen.address', text)
        self.assertIn('192.0.2.1', text)


# ------------------------------------------------------------------- U-8
class Ipv6PeerTextTestCase(unittest.TestCase):
    """U-8: RFC 5952 canonical text for an IPv6 peer."""

    def test_peer_ref_prints_compressed(self):
        ref = PeerRef(peer=None, peer_as=65001, local_as=65000, router_id=1,
                      addr=socket.inet_pton(socket.AF_INET6, 'fd00:30::15'),
                      is_ebgp=True)
        self.assertEqual(ref.as_dict()['peer'], 'fd00:30::15')


if __name__ == '__main__':
    unittest.main()
