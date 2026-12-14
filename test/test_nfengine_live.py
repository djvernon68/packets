"""nfengine's live path: UDP export, interface discovery, and capture
threads on real interfaces.

The capture tests need Linux and root: they make veth pairs (and VLAN and
bond interfaces on them), write frames into one end with a packet socket,
and capture on the other, where they arrive inbound. The records come back
over UDP to a socket in the test and are decoded with
``packets.protos.netflow``. Every interface is made with IPv6 off and no
address, so the kernel sends nothing of its own on them and the counts are
exact. Without root those tests are skipped; the UDP and rtnetlink tests
run as any user on Linux.
"""
import collections
import os
import shutil
import socket
import subprocess
import sys
import time
import unittest

from packets.nfengine.cache import FlowCache, FlowIds
from packets.nfengine.export import ExportStream

from test_reader_peek import eth, ip4, udp
from test_nfengine_cache import FIVE_TUPLE, S, T0, addr, udp4
from test_nfengine_export import data_fields, decode

LINUX = sys.platform.startswith('linux')
if LINUX:
    from packets.nfengine import links
    from packets.nfengine.capture import Capture, CaptureError
    from packets.nfengine.monitor import Monitor

ROOT = LINUX and os.geteuid() == 0 and shutil.which('ip') is not None

COLLECT = ['octetDeltaCount', 'packetDeltaCount', 'flowEndReason',
           'ingressInterface', 'flowId']


def sh(*args):
    subprocess.run(args, check=True, capture_output=True)


def ifindex(name):
    with open('/sys/class/net/%s/ifindex' % name) as f:
        return int(f.read())


class Collector:
    """A UDP socket that gathers what is sent to it."""

    def __init__(self, family=socket.AF_INET, host='127.0.0.1'):
        self.sock = socket.socket(family, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
        self.sock.bind((host, 0))
        self.address = self.sock.getsockname()[:2]

    def receive(self, quiet=0.3):
        """Every datagram until none has come for ``quiet`` seconds."""
        out = []
        self.sock.settimeout(quiet)
        while True:
            try:
                out.append(self.sock.recv(65535))
            except socket.timeout:
                return out

    def close(self):
        self.sock.close()


def tagged(frame, vid):
    """An Ethernet frame with an 802.1Q tag inserted."""
    return frame[:12] + b'\x81\x00' + vid.to_bytes(2, 'big') + frame[12:]


def inject(name, frames):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    try:
        s.bind((name, 0))
        for frame in frames:
            s.send(frame)
    finally:
        s.close()


def wait_for(predicate, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


def totals(records):
    out = collections.Counter()
    for r in records:
        out['packets'] += r['packetDeltaCount']
        out['octets'] += r['octetDeltaCount']
    return out


@unittest.skipUnless(LINUX, 'UDP export tests use Linux socket details')
class TestUdpExport(unittest.TestCase):

    def run_cache(self, stream, count=400):
        c = FlowCache(FIVE_TUPLE, COLLECT, exporters=[stream], seed=1,
                      keep=True)
        for i in range(count):
            c.offer(udp4(sport=1000 + i % 37, size=i % 200), T0 + i * S // 50)
        c.flush()
        return c.take()

    def test_messages_arrive_as_sent(self):
        col = Collector()
        try:
            stream = ExportStream(10, domain_id=3, destination=col.address)
            self.assertEqual(stream.destination, col.address)
            self.assertEqual(stream.exporter_address, '127.0.0.1')
            kept = self.run_cache(stream)
            got = col.receive()
        finally:
            col.close()
        self.assertEqual(stream.take(), [])     # sent, not kept
        self.assertEqual(len(got), stream.stats['messages'])
        records = data_fields(decode(got, 10))
        self.assertEqual(len(records), len(kept))
        self.assertEqual(totals(records), totals(kept))
        self.assertEqual(stream.stats['send_errors'], 0)

    def test_ipv6_collector(self):
        try:
            col = Collector(socket.AF_INET6, '::1')
        except OSError:
            self.skipTest('no IPv6 loopback')
        try:
            stream = ExportStream(9, destination=col.address)
            self.assertEqual(stream.max_length, 1500 - 40 - 8)
            self.assertEqual(stream.exporter_address, '::1')
            kept = self.run_cache(stream, 50)
            got = col.receive()
        finally:
            col.close()
        self.assertEqual(totals(data_fields(decode(got, 9))), totals(kept))

    def test_closed_stream_counts_what_it_could_not_send(self):
        col = Collector()
        try:
            stream = ExportStream(10, destination=col.address)
            stream.close()
            kept = self.run_cache(stream, 30)
        finally:
            col.close()
        st = stream.stats
        self.assertEqual(st['messages'], 0)
        self.assertEqual(st['not_sent_flows'], len(kept))
        self.assertEqual(st['not_sent_packets'], 30)

    def test_bad_destination(self):
        with self.assertRaises(ValueError):
            ExportStream(10, destination=('127.0.0.1', 0))
        with self.assertRaises(OSError):
            ExportStream(10, destination=('no-such-host.invalid', 2055))

    def test_uptime_base_is_set_once(self):
        stream = ExportStream(9)
        self.assertTrue(stream.set_uptime_base(T0))
        self.assertFalse(stream.set_uptime_base(T0 + S))


@unittest.skipUnless(LINUX, 'rtnetlink is Linux only')
class TestLinks(unittest.TestCase):

    def test_links_match_sysfs(self):
        table = links.links()
        for name in os.listdir('/sys/class/net'):
            if not os.path.exists('/sys/class/net/%s/ifindex' % name):
                continue                # bonding_masters, for one
            link = links.by_name(table, name)
            self.assertEqual(link.index, ifindex(name))
        self.assertTrue(any(link.loopback for link in table.values()))
        with self.assertRaises(ValueError):
            links.by_name(table, 'no-such-interface')

    def test_loopback_has_no_features(self):
        # lo reports features; an unknown one is None.
        self.assertIsNone(links.feature('lo', 'no-such-feature'))
        self.assertIsNone(links.feature('no-such-if', 'rx-vlan-filter'))

    def test_reported_and_overlaps_from_a_table(self):
        L = links.Link
        table = {1: L(1, 'eth0'), 2: L(2, 'eth1', master=5),
                 3: L(3, 'eth2', master=5), 5: L(5, 'bond0', kind='bond'),
                 6: L(6, 'eth0.100', kind='vlan', parent=1, vlan_id=100),
                 7: L(7, 'bond0.7', kind='vlan', parent=5, vlan_id=7),
                 8: L(8, 'eth1.7', kind='vlan', parent=2, vlan_id=7),
                 9: L(9, 'eth1.8', kind='vlan', parent=2, vlan_id=8),
                 10: L(10, 'br0', kind='bridge'),
                 11: L(11, 'veth1', master=10)}
        self.assertEqual(links.reported_interfaces(table, 'eth0'),
                         (1, {100: 6}))
        # A bond member is reported as the bond; the bond's own VLAN
        # subinterface wins over the member's for the same tag.
        self.assertEqual(links.reported_interfaces(table, 'eth1'),
                         (5, {7: 7, 8: 9}))
        # A bridge port keeps its own ifIndex.
        self.assertEqual(links.reported_interfaces(table, 'veth1'),
                         (11, {}))
        self.assertEqual(links.overlaps(table, ['eth0', 'eth0.100']),
                         [('eth0', 'eth0.100')])
        self.assertEqual(links.overlaps(table, ['bond0.7', 'eth2']),
                         [('bond0.7', 'eth2')])
        self.assertEqual(links.overlaps(table, ['br0', 'veth1']),
                         [('br0', 'veth1')])
        self.assertEqual(links.overlaps(table, ['eth1', 'eth2']), [])
        self.assertEqual(links.overlaps(table, ['eth0', 'eth1', 'br0']), [])


class _Net:
    """veth pairs, VLANs and bonds for one test, removed afterwards."""

    def __init__(self):
        self.made = []
        self.tag = '%x' % (os.getpid() & 0xFFFF)

    def name(self, stem):
        return 'nf%s%s' % (stem, self.tag)

    def quiet(self, name):
        # Not sysctl: a VLAN's name has a dot, sysctl's separator.
        with open('/proc/sys/net/ipv6/conf/%s/disable_ipv6' % name,
                  'w') as f:
            f.write('1')

    def veth(self, stem):
        a, b = self.name(stem + 'a'), self.name(stem + 'b')
        sh('ip', 'link', 'add', a, 'type', 'veth', 'peer', 'name', b)
        self.made.append(a)
        for n in (a, b):
            self.quiet(n)
            sh('ip', 'link', 'set', n, 'up')
        return a, b

    def vlan(self, parent, vid):
        name = '%s.%d' % (parent, vid)
        sh('ip', 'link', 'add', 'link', parent, 'name', name, 'type', 'vlan',
           'id', str(vid))
        self.made.insert(0, name)
        self.quiet(name)
        sh('ip', 'link', 'set', name, 'up')
        return name

    def bond(self, stem, member):
        name = self.name(stem)
        sh('ip', 'link', 'add', name, 'type', 'bond')
        self.made.insert(0, name)
        self.quiet(name)
        sh('ip', 'link', 'set', member, 'down')
        sh('ip', 'link', 'set', member, 'master', name)
        sh('ip', 'link', 'set', member, 'up')
        sh('ip', 'link', 'set', name, 'up')
        return name

    def close(self):
        for name in self.made:
            subprocess.run(['ip', 'link', 'del', name], capture_output=True)


@unittest.skipUnless(ROOT, 'live capture needs Linux and root')
class TestLiveCapture(unittest.TestCase):

    def setUp(self):
        self.net = _Net()
        self.addCleanup(self.net.close)
        self.a, self.b = self.net.veth('x')
        self.col = Collector()
        self.addCleanup(self.col.close)

    def stream(self, version=10, **kwargs):
        kwargs.setdefault('domain_id', 9)
        return ExportStream(version, destination=self.col.address, **kwargs)

    def monitor(self, streams, interfaces=None, **kwargs):
        m = Monitor(kwargs.pop('match', FIVE_TUPLE),
                    kwargs.pop('collect', COLLECT),
                    interfaces=interfaces or [self.b], exporters=streams,
                    **kwargs)
        m.start()
        self.addCleanup(m.stop)
        return m

    def metered(self, m, count, name=None):
        name = name or self.b
        ok = wait_for(lambda: m.captures[name].stats['metered'] >= count)
        self.assertTrue(ok, m.captures[name].stats)

    def test_inbound_only_counts_and_udp_export(self):
        st = self.stream()
        m = self.monitor([st])
        frames = [udp4(sport=2000 + i % 30, size=i % 100) for i in range(300)]
        inject(self.a, frames)
        # Sent out of the capture interface: outbound, never counted.
        inject(self.b, [udp4(sport=9, dport=9)] * 50)
        self.metered(m, 300)
        time.sleep(0.2)
        m.stop()
        records = data_fields(decode(self.col.receive(), 10))
        stats = m.stats()['interfaces'][self.b]
        self.assertEqual(stats['metered'], 300)
        self.assertEqual(stats['packets'], 300)
        self.assertEqual(len(records), 30)
        self.assertEqual(totals(records)['packets'], 300)
        self.assertEqual(totals(records)['octets'],
                         sum(len(f) - 14 for f in frames))
        self.assertEqual({r['ingressInterface'] for r in records},
                         {ifindex(self.b)})
        self.assertEqual({r['flowEndReason'] for r in records}, {4})
        self.assertEqual(len({r['flowId'] for r in records}), 30)
        self.assertGreaterEqual(stats['kernel_received'], 300)
        self.assertEqual(stats['kernel_dropped'], 0)
        self.assertGreater(stats['scans'], 0)
        self.assertFalse(stats['running'])
        self.assertIsNone(stats['error'])
        self.assertEqual(st.stats['records'], 30)
        self.assertEqual(st.stats['sequence'], 30)

    def test_idle_timeout_exports_while_running(self):
        m = self.monitor([self.stream()], inactive=0.3)
        inject(self.a, [udp4(sport=7)] * 3)
        self.metered(m, 3)
        got = []
        self.assertTrue(wait_for(
            lambda: got.extend(self.col.receive(0.05)) or any(
                r['flowEndReason'] == 1
                for r in data_fields(decode(got, 10))), 3))
        self.assertEqual(m.stats()['interfaces'][self.b]['flows'], 0)

    def test_record_times_are_wall_clock(self):
        before = time.time()
        m = self.monitor([self.stream()],
                         collect=COLLECT + ['flowStartMilliseconds'])
        inject(self.a, [udp4()])
        self.metered(m, 1)
        m.stop()
        packets = decode(self.col.receive(), 10)
        start = data_fields(packets)[0]['flowStartMilliseconds']
        self.assertLessEqual(abs(start / 1000 - before), 5)
        self.assertLessEqual(abs(packets[-1].header.export_time -
                                 time.time()), 5)

    def test_vlan_subinterface_is_reported(self):
        sub = self.net.vlan(self.b, 100)
        m = self.monitor([self.stream()])
        self.assertEqual(m.interface_info[self.b]['vlans'],
                         {100: ifindex(sub)})
        frame = udp4(sport=5)
        inject(self.a, [frame] * 2 + [tagged(frame, 100)] * 3 +
               [tagged(frame, 200)] * 4)
        self.metered(m, 9)
        m.stop()
        records = data_fields(decode(self.col.receive(), 10))
        # One 5-tuple on three VLANs: three flows (the tag is in the key).
        by_if = collections.Counter()
        for r in records:
            by_if[r['ingressInterface']] += r['packetDeltaCount']
        self.assertEqual(len(records), 3)
        self.assertEqual(by_if, {ifindex(self.b): 6, ifindex(sub): 3})

    def test_vlan_id_as_a_match_field(self):
        sub = self.net.vlan(self.b, 100)
        m = self.monitor([self.stream()], match=FIVE_TUPLE + ['vlanId'])
        frame = udp4(sport=5)
        inject(self.a, [tagged(frame, 100)] * 2 + [frame])
        self.metered(m, 3)
        m.stop()
        records = data_fields(decode(self.col.receive(), 10))
        self.assertEqual(sorted((r['vlanId'], r['ingressInterface'],
                                 r['packetDeltaCount']) for r in records),
                         [(0, ifindex(self.b), 1), (100, ifindex(sub), 2)])

    def test_bond_member_is_reported_as_the_bond(self):
        bond = self.net.bond('bd', self.b)
        sub = self.net.vlan(bond, 7)
        m = self.monitor([self.stream()])
        frame = udp4(sport=5)
        inject(self.a, [frame, tagged(frame, 7)])
        self.metered(m, 2)
        m.stop()
        got = {r['ingressInterface']
               for r in data_fields(decode(self.col.receive(), 10))}
        self.assertEqual(got, {ifindex(bond), ifindex(sub)})

    def test_stacked_interfaces_are_refused(self):
        sub = self.net.vlan(self.b, 100)
        m = Monitor(FIVE_TUPLE, COLLECT, interfaces=[self.b, sub],
                    exporters=[self.stream()])
        with self.assertRaisesRegex(ValueError, 'twice'):
            m.start()
        self.assertEqual(m.captures, {})

    def test_flow_ids_are_unique_across_threads(self):
        c, d = self.net.veth('y')
        m = self.monitor([self.stream()], interfaces=[self.b, d])
        frames = [udp4(sport=3000 + i) for i in range(40)]
        inject(self.a, frames)
        inject(c, frames)
        self.metered(m, 40, self.b)
        self.metered(m, 40, d)
        m.stop()
        records = data_fields(decode(self.col.receive(), 10))
        self.assertEqual(len(records), 80)
        self.assertEqual(len({r['flowId'] for r in records}), 80)
        self.assertEqual({r['ingressInterface'] for r in records},
                         {ifindex(self.b), ifindex(d)})

    def test_v5_and_v9_streams_share_the_captures(self):
        from packets.nfengine.records import NETFLOW_ORIGINAL
        col9 = Collector()
        self.addCleanup(col9.close)
        v5 = self.stream(5)
        v9 = ExportStream(9, destination=col9.address)
        m = Monitor(*NETFLOW_ORIGINAL, interfaces=[self.b],
                    exporters=[v5, v9])
        m.start()
        self.addCleanup(m.stop)
        inject(self.a, [udp4(sport=1 + i % 5) for i in range(50)])
        self.metered(m, 50)
        m.stop()
        for col, version in ((self.col, 5), (col9, 9)):
            packets = decode(col.receive(), version)
            self.assertEqual(sum(len(p.records) for p in packets), 5,
                             version)

    def test_cache_pages_and_clear_while_running(self):
        m = self.monitor([self.stream()])
        frames = [udp4(sport=1 + i % 60000, src=i // 60000)
                  for i in range(2500)]
        inject(self.a, frames)
        self.metered(m, 2500)
        seen = []
        cursor = 0
        while cursor is not None:
            page, cursor = m.cache_page(self.b, cursor, 1000)
            self.assertLessEqual(len(page), 1000)
            seen += page
        self.assertEqual(len(seen), 2500)
        self.assertEqual(len({(r['sourceIPv4Address'],
                               r['sourceTransportPort']) for r in seen}),
                         2500)
        self.assertNotIn('flowEndReason', seen[0])
        stats = m.stats()['interfaces'][self.b]
        self.assertGreaterEqual(stats['requests'], 3)
        m.clear(self.b)
        self.assertEqual(m.stats()['interfaces'][self.b]['flows'], 0)
        records = data_fields(decode(self.col.receive(), 10))
        self.assertEqual(len(records), 2500)
        self.assertEqual({r['flowEndReason'] for r in records}, {4})
        self.assertEqual(m.cache_page(self.b), ([], None))
        with self.assertRaises(ValueError):
            m.cache_page('no-such-if')

    def test_pages_of_a_stopped_monitor(self):
        m = self.monitor([self.stream()])
        inject(self.a, [udp4(sport=4)])
        self.metered(m, 1)
        m.stop()
        self.assertEqual(m.cache_page(self.b), ([], None))

    def test_ipv6_monitor_sees_no_ipv4(self):
        m = self.monitor([self.stream()], ip_version=6,
                         collect=COLLECT)
        inject(self.a, [udp4()] * 5)
        time.sleep(0.3)
        stats = m.stats()['interfaces'][self.b]
        self.assertEqual(stats['packets'], 0)   # filtered in the kernel

    def test_capture_filter(self):
        m = self.monitor([self.stream()], bpf='udp dst port 53')
        inject(self.a, [udp4(dport=53)] * 3 + [udp4(dport=54)] * 4)
        self.metered(m, 3)
        time.sleep(0.2)
        self.assertEqual(m.stats()['interfaces'][self.b]['packets'], 3)
        self.assertEqual(m.captures[self.b].filter,
                         '(ip) and (udp dst port 53)')

    def test_refusals(self):
        st = self.stream()
        with self.assertRaisesRegex(CaptureError, 'bad capture filter'):
            self.monitor([st], bpf='not a filter (')
        with self.assertRaisesRegex(ValueError, 'no interface'):
            self.monitor([st], interfaces=['nf-no-such'])
        with self.assertRaisesRegex(ValueError, 'twice'):
            Monitor(FIVE_TUPLE, COLLECT, interfaces=[self.b, self.b])
        cache = FlowCache(FIVE_TUPLE, COLLECT, ip_version=4, keep=False)
        cap = Capture(cache, self.b)
        cap._refuse_direction = True
        with self.assertRaisesRegex(CaptureError, 'inbound-only'):
            cap.open()
        with self.assertRaisesRegex(ValueError, 'keep=False'):
            Capture(FlowCache(FIVE_TUPLE, COLLECT, ip_version=4), self.b)
        with self.assertRaisesRegex(ValueError, 'family'):
            Capture(cache, self.b, ip_version=6)

    def test_a_failed_start_closes_what_it_opened(self):
        c, d = self.net.veth('z')
        m = Monitor(FIVE_TUPLE, COLLECT, interfaces=[self.b, d],
                    exporters=[self.stream()], bpf='vlan 1 and ')
        with self.assertRaises(CaptureError):
            m.start()
        self.assertEqual(m.captures, {})

    def test_interface_going_away_ends_its_thread(self):
        c, d = self.net.veth('w')
        m = self.monitor([self.stream()], interfaces=[self.b, d])
        inject(c, [udp4(sport=8)] * 4)
        self.metered(m, 4, d)
        sh('ip', 'link', 'del', c)
        self.net.made.remove(c)
        self.assertTrue(wait_for(lambda: not m.captures[d].running, 5))
        self.assertTrue(m.stats()['interfaces'][d]['error'])
        self.assertTrue(m.captures[self.b].running)
        records = data_fields(decode(self.col.receive(), 10))
        self.assertEqual(totals(records)['packets'], 4)

    def test_options_records(self):
        st = self.stream(exporting_process_id=1)
        m = self.monitor([st], options={kind: 600 for kind in (
            'metering-statistics', 'metering-reliability',
            'exporting-reliability', 'flow-keys', 'interface-table')})
        inject(self.a, [udp4()])
        self.metered(m, 1)
        m.stop()
        rows = [r.fields for p in decode(self.col.receive(), 10)
                for r in p.records]
        names = {r.get('interfaceName'): r.get('ingressInterface')
                 for r in rows}
        self.assertEqual(names[self.b], ifindex(self.b))
        ignored = [r for r in rows if 'ignoredPacketTotalCount' in r]
        self.assertEqual(ignored[0]['ignoredPacketTotalCount'], 0)
        keys = [r for r in rows if 'flowKeyIndicator' in r]
        self.assertEqual(keys[0]['flowKeyIndicator'], 0b11111)
        stats = [r for r in rows if 'exportedMessageTotalCount' in r]
        self.assertEqual(stats[0]['meteringProcessId'], 1)
        self.assertTrue(any('notSentFlowTotalCount' in r for r in rows))

    def test_options_need_an_exporting_process_id(self):
        with self.assertRaisesRegex(ValueError, 'exporting_process_id'):
            Monitor(FIVE_TUPLE, COLLECT, interfaces=[self.b],
                    exporters=[self.stream()],
                    options={'exporting-reliability': 60})
        with self.assertRaisesRegex(ValueError, 'unknown options'):
            Monitor(FIVE_TUPLE, COLLECT, interfaces=[self.b],
                    options={'sampling': 60})

    def test_veth_reports_its_vlan_filter_feature(self):
        m = self.monitor([self.stream()])
        info = m.interface_info[self.b]
        self.assertEqual(info['ifindex'], ifindex(self.b))
        feature = info['rx_vlan_filter']
        self.assertTrue(feature is None or set(feature) ==
                        {'active', 'fixed'})


if __name__ == '__main__':
    unittest.main()
