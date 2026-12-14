"""nfengine's flow cache, run offline.

The cache is driven here the way a pcap file drives it: packet time is the
expiry clock (answer 17), so every timeout is exact and every run is
deterministic. Records come back from ``FlowCache.take()`` as dicts keyed by
IANA name.

The central check is conservation: once everything is flushed, the packets
and octets per key in the exported records are exactly those offered, with
nothing lost or counted twice, however the records were split by timeouts,
evictions or counter widths.
"""
import collections
import os
import random
import shutil
import struct
import tempfile
import unittest

from packets.nfengine import extract as ex
from packets.nfengine.cache import (END_ACTIVE, END_FORCED, END_IDLE,
                                    END_OF_FLOW, END_RESOURCES, FlowCache)

from test_reader_peek import eth, ip4, ip6, tcp, udp
from test_nfengine_extract import nflog, tcp_flags

S = 10 ** 9                     # one second, in ns
T0 = 1700000000 * S

FIVE_TUPLE = ['sourceIPv4Address', 'destinationIPv4Address',
              'protocolIdentifier', 'sourceTransportPort',
              'destinationTransportPort']
COUNTS = ['octetDeltaCount', 'packetDeltaCount', 'flowEndReason']


def addr(n):
    return bytes([10, 0, n >> 8 & 0xFF, n & 0xFF])


def udp4(sport=1000, dport=53, size=0, src=1, dst=2, ttl=64, tos=0):
    hdr = bytearray(ip4(17, udp(sport, dport, b'x' * size)))
    hdr[1] = tos
    hdr[8] = ttl
    hdr[12:16] = addr(src)
    hdr[16:20] = addr(dst)
    return eth(0x0800, bytes(hdr))


def tcp4(flags, sport=40000, dport=80, size=0, seq=1):
    return eth(0x0800, ip4(6, tcp_flags(sport, dport, flags, seq=seq)
                           + b'x' * size))


def cache(collect=COUNTS, match=FIVE_TUPLE, **kwargs):
    kwargs.setdefault('seed', 1)
    return FlowCache(match, collect, **kwargs)


def write_pcap(path, packets, linktype=ex.LINKTYPE_ETHERNET):
    """A classic pcap with nanosecond timestamps (magic 0xa1b23c4d)."""
    with open(path, 'wb') as handle:
        handle.write(struct.pack('<IHHiIII', 0xA1B23C4D, 2, 4, 0, 0, 65535,
                                 linktype))
        for ts, data in packets:
            handle.write(struct.pack('<IIII', ts // S, ts % S, len(data),
                                     len(data)))
            handle.write(data)


class TestRecordLayout(unittest.TestCase):

    def test_bad_records_are_refused(self):
        bad = [
            ([], COUNTS),
            (['noSuchField'], COUNTS),
            (FIVE_TUPLE + ['sourceIPv4Address'], COUNTS),
            (['octetDeltaCount'], COUNTS),              # not a key field
            (FIVE_TUPLE, ['bgpSourceAsNumber']),         # group D
            (FIVE_TUPLE, ['samplingInterval']),          # postponed
            (FIVE_TUPLE, ['sourceTransportPort']),       # key only
            (FIVE_TUPLE, ['interfaceName']),             # options only
            (FIVE_TUPLE, ['observationPointId']),        # no value given
            (FIVE_TUPLE, [['ipTTL', 1]]),                # not reducible
            (FIVE_TUPLE, [['octetDeltaCount', 9]]),      # longer than 8
            (FIVE_TUPLE, [['octetDeltaCount', 0]]),
        ]
        for match, collect in bad:
            with self.subTest(match=match, collect=collect):
                self.assertRaises(ValueError, FlowCache, match, collect)

    def test_bad_settings_are_refused(self):
        for kwargs in ({'entries': 0}, {'inactive': 0}, {'active': -1},
                       {'ip_version': 5}, {'end_delay': -1}):
            self.assertRaises(ValueError, cache, **kwargs)

    def test_init_runs_once(self):
        c = cache()
        self.assertRaises(TypeError, c.__init__, FIVE_TUPLE, COUNTS)

    def test_record_order(self):
        c = cache(['packetDeltaCount', 'ipTTL', 'flowEndReason'],
                  match=['destinationIPv4Address', 'sourceIPv4Address'])
        c.offer(udp4(), T0)
        c.flush()
        self.assertEqual(list(c.take()[0]),
                         ['destinationIPv4Address', 'sourceIPv4Address',
                          'packetDeltaCount', 'ipTTL', 'flowEndReason'])


class TestAggregation(unittest.TestCase):

    def test_rules(self):
        c = cache(['octetDeltaCount', 'packetDeltaCount', 'octetTotalCount',
                   'packetTotalCount', 'minimumIpTotalLength',
                   'maximumIpTotalLength', 'minimumTTL', 'maximumTTL',
                   'ipTTL', 'ipClassOfService', 'flowEndReason'],
                  match=['sourceIPv4Address', 'destinationIPv4Address'])
        c.offer(udp4(size=10, ttl=60, tos=4), T0)
        c.offer(udp4(size=100, ttl=50, tos=8, sport=7), T0 + 1)
        c.offer(udp4(size=0, ttl=70, tos=12, dport=9), T0 + 2)
        c.flush()
        record, = c.take()
        self.assertEqual(record['packetDeltaCount'], 3)
        self.assertEqual(record['octetDeltaCount'], 38 + 128 + 28)
        self.assertEqual(record['octetTotalCount'], 38 + 128 + 28)
        self.assertEqual(record['packetTotalCount'], 3)
        self.assertEqual(record['minimumIpTotalLength'], 28)
        self.assertEqual(record['maximumIpTotalLength'], 128)
        self.assertEqual(record['minimumTTL'], 50)
        self.assertEqual(record['maximumTTL'], 70)
        self.assertEqual(record['ipTTL'], 60)            # first packet
        self.assertEqual(record['ipClassOfService'], 4)  # first packet
        self.assertEqual(record['flowEndReason'], END_FORCED)

    def test_tcp_flags_are_ored(self):
        c = cache(['tcpControlBits', 'tcpSequenceNumber'], end_delay=10)
        c.offer(tcp4(0x02, seq=100), T0)
        c.offer(tcp4(0x10, seq=101), T0 + 1)
        c.offer(tcp4(0x18, seq=101), T0 + 2)
        c.flush()
        record, = c.take()
        self.assertEqual(record['tcpControlBits'], 0x1A)
        self.assertEqual(record['tcpSequenceNumber'], 100)

    def test_coarser_key_merges_flows(self):
        c = cache(['packetDeltaCount'],
                  match=['sourceIPv4Address', 'destinationIPv4Address'])
        for port in range(20):
            c.offer(udp4(sport=port), T0 + port)
        c.flush()
        self.assertEqual([r['packetDeltaCount'] for r in c.take()], [20])

    def test_times(self):
        c = cache(['flowStartSeconds', 'flowEndSeconds',
                   'flowStartMilliseconds', 'flowEndMilliseconds',
                   'flowStartMicroseconds', 'flowEndMicroseconds',
                   'flowStartNanoseconds', 'flowEndNanoseconds',
                   'flowStartSysUpTime', 'flowEndSysUpTime',
                   'flowStartDeltaMicroseconds', 'flowEndDeltaMicroseconds'],
                  uptime_base=T0 - 5 * S)
        first = T0 + 123456789
        last = T0 + 2 * S + 987654321
        c.offer(udp4(), first)
        c.offer(udp4(), last)
        c.expire(last + 20 * S)
        record, = c.take()
        self.assertEqual(record['flowStartSeconds'], first // S)
        self.assertEqual(record['flowEndSeconds'], last // S)
        self.assertEqual(record['flowStartMilliseconds'], first // 10**6)
        self.assertEqual(record['flowEndMilliseconds'], last // 10**6)
        self.assertEqual(record['flowStartMicroseconds'], first // 1000)
        self.assertEqual(record['flowEndMicroseconds'], last // 1000)
        self.assertEqual(record['flowStartNanoseconds'], first)
        self.assertEqual(record['flowEndNanoseconds'], last)
        self.assertEqual(record['flowStartSysUpTime'], 5123)
        self.assertEqual(record['flowEndSysUpTime'], 7987)
        # Counted back from the export time in whole seconds (RFC 5102),
        # T0 + 22 s here.
        self.assertEqual(record['flowEndDeltaMicroseconds'],
                         22 * 10**6 - 2987654)
        self.assertEqual(record['flowStartDeltaMicroseconds'],
                         22 * 10**6 - 123456)

    def test_address_family_filter(self):
        c = cache(['packetDeltaCount'], ip_version=6,
                  match=['sourceIPv6Address', 'destinationIPv6Address'])
        c.offer(udp4(), T0)
        c.offer(eth(0x86DD, ip6(17, udp(1, 2))), T0)
        c.offer(eth(0x0806, b'\x00' * 28), T0)
        c.flush()
        self.assertEqual(len(c.take()), 1)
        stats = c.stats
        self.assertEqual(stats['packets'], 3)
        self.assertEqual(stats['metered'], 1)
        self.assertEqual(stats['other_family'], 1)
        self.assertEqual(stats['not_ip'], 1)

    def test_nflog_and_raw_ip_packets(self):
        c = cache()
        c.offer(nflog(ip4(17, udp(1000, 53))), T0,
                linktype=ex.LINKTYPE_NFLOG)
        c.offer(ip4(17, udp(1000, 53)), T0 + 1, linktype=ex.LINKTYPE_RAW)
        c.flush()
        record, = c.take()
        self.assertEqual(record['packetDeltaCount'], 2)
        self.assertEqual(record['octetDeltaCount'], 56)


class TestExpiry(unittest.TestCase):

    def test_idle_timeout_is_exact(self):
        c = cache(inactive=15)
        c.offer(udp4(), T0)
        c.offer(udp4(), T0 + 5 * S)
        c.expire(T0 + 20 * S - 1)
        self.assertEqual(c.take(), [])
        self.assertEqual(len(c), 1)
        c.expire(T0 + 20 * S)
        record, = c.take()
        self.assertEqual(record['flowEndReason'], END_IDLE)
        self.assertEqual(record['packetDeltaCount'], 2)
        self.assertEqual(len(c), 0)

    def test_idle_order_follows_the_last_packet(self):
        c = cache(['packetDeltaCount'], match=['sourceTransportPort'],
                  inactive=10)
        for port in (1, 2, 3):
            c.offer(udp4(sport=port), T0)
        c.offer(udp4(sport=1), T0 + 5 * S)       # 1 is now the most recent
        c.expire(T0 + 10 * S)
        self.assertEqual(sorted(r['sourceTransportPort'] for r in c.take()),
                         [2, 3])
        c.expire(T0 + 15 * S)
        self.assertEqual([r['sourceTransportPort'] for r in c.take()], [1])

    def test_active_timeout_splits_and_the_flow_carries_on(self):
        c = cache(['packetDeltaCount', 'packetTotalCount',
                   'flowStartMilliseconds', 'tcpSequenceNumber',
                   'flowEndReason'], inactive=15, active=60,
                  match=FIVE_TUPLE)
        for second in range(0, 100, 10):
            c.offer(tcp4(0x10, seq=second), T0 + second * S)
            c.expire(T0 + second * S)
        c.expire(T0 + 100 * S)
        first, = c.take()
        self.assertEqual(first['flowEndReason'], END_ACTIVE)
        self.assertEqual(first['packetDeltaCount'], 7)      # 0..60 s
        self.assertEqual(first['packetTotalCount'], 7)
        c.expire(T0 + 105 * S)
        second, = c.take()
        self.assertEqual(second['flowEndReason'], END_IDLE)
        self.assertEqual(second['packetDeltaCount'], 3)     # 70..90 s
        self.assertEqual(second['packetTotalCount'], 10)
        # The second record has its own start and first-packet values.
        self.assertEqual(second['flowStartMilliseconds'],
                         (T0 + 70 * S) // 10**6)
        self.assertEqual(second['tcpSequenceNumber'], 70)

    def test_a_split_flow_with_no_more_packets_leaves_quietly(self):
        c = cache(inactive=100, active=10)
        c.offer(udp4(), T0)
        c.expire(T0 + 10 * S)
        self.assertEqual(c.take()[0]['flowEndReason'], END_ACTIVE)
        self.assertEqual(len(c), 1)
        c.expire(T0 + 100 * S)
        self.assertEqual(c.take(), [])
        self.assertEqual(len(c), 0)

    def test_no_active_timeout(self):
        c = cache(inactive=10, active=0)
        for second in range(0, 1000, 5):
            c.offer(udp4(), T0 + second * S)
            c.expire(T0 + second * S)
        self.assertEqual(c.take(), [])

    def test_fin_ends_the_flow_after_the_end_delay(self):
        c = cache(['packetDeltaCount', 'tcpControlBits', 'flowEndReason'],
                  end_delay=1, inactive=15)
        c.offer(tcp4(0x02), T0)
        c.offer(tcp4(0x10), T0 + S)
        c.offer(tcp4(0x11), T0 + 2 * S)                    # FIN
        c.offer(tcp4(0x10), T0 + 2 * S + S // 2)           # last ACK
        c.expire(T0 + 3 * S - 1)
        self.assertEqual(c.take(), [])
        c.expire(T0 + 3 * S)
        record, = c.take()
        self.assertEqual(record['flowEndReason'], END_OF_FLOW)
        self.assertEqual(record['packetDeltaCount'], 4)
        self.assertEqual(record['tcpControlBits'], 0x13)
        self.assertEqual(len(c), 0)

    def test_rst(self):
        c = cache(end_delay=0)
        c.offer(tcp4(0x02), T0)
        c.offer(tcp4(0x14), T0 + 1)
        c.expire(T0 + 1)
        self.assertEqual(c.take()[0]['flowEndReason'], END_OF_FLOW)

    def test_an_ended_flow_reached_by_a_timer_is_still_ended(self):
        c = cache(end_delay=100, active=5, inactive=50)
        c.offer(tcp4(0x11), T0)
        c.expire(T0 + 5 * S)
        self.assertEqual(c.take()[0]['flowEndReason'], END_OF_FLOW)
        self.assertEqual(len(c), 0)

    def test_full_cache_evicts_the_longest_idle(self):
        c = cache(['packetDeltaCount', 'flowEndReason'],
                  match=['sourceTransportPort'], entries=2)
        c.offer(udp4(sport=1), T0)
        c.offer(udp4(sport=2), T0 + 1)
        c.offer(udp4(sport=1), T0 + 2)
        c.offer(udp4(sport=3), T0 + 3)          # evicts 2
        record, = c.take()
        self.assertEqual(record, {'sourceTransportPort': 2,
                                  'packetDeltaCount': 1,
                                  'flowEndReason': END_RESOURCES})
        self.assertEqual(c.stats['evictions'], 1)
        self.assertEqual(len(c), 2)

    def test_counter_width_splits_before_a_wrap(self):
        c = cache([['octetDeltaCount', 1], 'packetDeltaCount',
                   'flowEndReason'])
        for i in range(10):
            c.offer(udp4(size=72), T0 + i)      # 100 octets each
        c.flush()
        records = c.take()
        self.assertEqual([r['octetDeltaCount'] for r in records],
                         [200] * 5)
        self.assertEqual([r['flowEndReason'] for r in records],
                         [END_FORCED] * 5)
        for record in records:
            self.assertLessEqual(record['octetDeltaCount'], 255)

    def test_packet_width_and_totals(self):
        c = cache(['packetDeltaCount', ['packetTotalCount', 1],
                   'flowEndReason'], match=['sourceIPv4Address'])
        for i in range(600):
            c.offer(udp4(), T0 + i)
        c.flush()
        records = c.take()
        self.assertEqual(sum(r['packetDeltaCount'] for r in records), 600)
        for record in records:
            self.assertLessEqual(record['packetTotalCount'], 255)

    def test_clock_never_goes_back(self):
        c = cache(inactive=10)
        c.offer(udp4(sport=1), T0 + 20 * S)
        c.offer(udp4(sport=2), T0)              # earlier: clamped
        c.expire(T0 + 29 * S)
        self.assertEqual(c.take(), [])
        c.expire(T0 + 30 * S)
        self.assertEqual(len(c.take()), 2)


class TestConservation(unittest.TestCase):
    """Random traffic through caches of several sizes. Besides the totals,
    ``FlowCache._verify`` checks the table and the lists as the cache churns:
    a key in two entries, an entry its lookup cannot reach, or a list out of
    clock order would keep the totals right and still be a bug."""

    def run_random(self, seed, entries, keys, packets, **kwargs):
        rng = random.Random(seed)
        c = cache(['octetDeltaCount', 'packetDeltaCount',
                   'octetTotalCount', 'flowEndReason'],
                  match=['sourceIPv4Address', 'sourceTransportPort'],
                  entries=entries, seed=seed, **kwargs)
        offered = collections.Counter()
        octets = collections.Counter()
        now = T0
        for _ in range(packets):
            now += rng.randrange(0, S // 10)
            key = rng.randrange(keys)
            size = rng.randrange(64)
            flags = rng.choice((0x10, 0x10, 0x10, 0x18, 0x02, 0x11, 0x04))
            if rng.random() < 0.5:
                frame = udp4(sport=key % 7, src=key, size=size)
            else:
                frame = eth(0x0800, ip4(6, tcp_flags(key % 7, 80, flags)
                                        + b'x' * size))
                frame = frame[:26] + addr(key) + frame[30:]
            c.offer(frame, now)
            ident = ('10.0.%d.%d' % (key >> 8, key & 255), key % 7)
            offered[ident] += 1
            octets[ident] += len(frame) - 14
            if rng.random() < 0.05:
                c.expire(now)
            self.assertLessEqual(len(c), entries)
            if rng.random() < 0.02:
                c._verify()
        c._verify()
        c.flush()
        c._verify()
        got = collections.Counter()
        got_octets = collections.Counter()
        for record in c.take():
            ident = (record['sourceIPv4Address'],
                     record['sourceTransportPort'])
            got[ident] += record['packetDeltaCount']
            got_octets[ident] += record['octetDeltaCount']
            self.assertGreater(record['packetDeltaCount'], 0)
        self.assertEqual(got, offered)
        self.assertEqual(got_octets, octets)
        self.assertEqual(len(c), 0)
        return c.stats

    def test_small_cache_heavy_eviction(self):
        stats = self.run_random(1, entries=16, keys=500, packets=20000,
                                inactive=2, active=5, end_delay=0.5)
        self.assertGreater(stats['evictions'], 1000)
        self.assertGreater(stats['end_of_flow'], 100)

    def test_large_cache_timeouts(self):
        stats = self.run_random(2, entries=4096, keys=40, packets=30000,
                                inactive=2, active=3)
        self.assertGreater(stats['idle'] + stats['end_of_flow'], 100)
        self.assertGreater(stats['active'], 10)
        self.assertEqual(stats['evictions'], 0)

    def test_one_entry(self):
        self.run_random(3, entries=1, keys=5, packets=2000)


class TestPcapFiles(unittest.TestCase):

    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir)

    def path(self, name):
        return os.path.join(self.dir, name)

    def test_run_pcap_matches_offer(self):
        rng = random.Random(5)
        packets = []
        now = T0
        for _ in range(3000):
            now += rng.randrange(S // 2)
            port = rng.randrange(40)
            if rng.random() < 0.3:
                frame = eth(0x86DD, ip6(17, udp(port, 53, b'y' * port)))
            else:
                frame = udp4(sport=port, size=rng.randrange(100))
            packets.append((now, frame))
        packets.append((now, eth(0x0806, b'\x00' * 28)))
        write_pcap(self.path('mixed.pcap'), packets)

        collect = ['octetDeltaCount', 'packetDeltaCount',
                   'flowStartNanoseconds', 'flowEndNanoseconds',
                   'flowEndReason']
        match = ['ipVersion', 'protocolIdentifier', 'sourceTransportPort']
        from_file = cache(collect, match=match, inactive=5, active=30)
        from_file.run_pcap(self.path('mixed.pcap'), scan_interval=0.1)
        by_hand = cache(collect, match=match, inactive=5, active=30)
        next_scan = None
        for ts, frame in packets:
            by_hand.offer(frame, ts)
            if next_scan is None or ts >= next_scan:
                by_hand.expire(ts)
                next_scan = ts + S // 10
        by_hand.flush()
        self.assertEqual(from_file.take(), by_hand.take())
        self.assertEqual(from_file.stats, by_hand.stats)
        self.assertEqual(from_file.stats['not_ip'], 1)

    def test_bpf_filter(self):
        packets = [(T0 + i, udp4(dport=53 if i % 3 else 123))
                   for i in range(30)]
        write_pcap(self.path('dns.pcap'), packets)
        c = cache(['packetDeltaCount'], match=['destinationTransportPort'])
        c.run_pcap(self.path('dns.pcap'), 'udp port 123')
        self.assertEqual(c.take(), [{'destinationTransportPort': 123,
                                     'packetDeltaCount': 10}])
        self.assertRaises(ValueError, c.run_pcap, self.path('dns.pcap'),
                          'not a filter (')

    def test_nflog_file(self):
        packets = [(T0 + i * S, nflog(ip4(6, tcp(1, 2)), outdev=2))
                   for i in range(4)]
        write_pcap(self.path('nflog.pcap'), packets, ex.LINKTYPE_NFLOG)
        c = cache()
        c.run_pcap(self.path('nflog.pcap'))
        record, = c.take()
        self.assertEqual(record['packetDeltaCount'], 4)
        self.assertEqual(record['sourceTransportPort'], 1)

    def test_flush_false_keeps_the_flows(self):
        write_pcap(self.path('one.pcap'), [(T0, udp4())])
        c = cache()
        c.run_pcap(self.path('one.pcap'), flush=False)
        self.assertEqual(c.take(), [])
        self.assertEqual(len(c), 1)

    def test_errors(self):
        c = cache()
        self.assertRaises(OSError, c.run_pcap, self.path('missing.pcap'))
        write_pcap(self.path('ppp.pcap'), [(T0, b'\x00' * 20)], linktype=9)
        self.assertRaises(ValueError, c.run_pcap, self.path('ppp.pcap'))

    def test_igmp_capture(self):
        cap = os.path.join(os.path.dirname(__file__), 'igmp_v2.pcap')
        c = cache(['packetDeltaCount'],
                  match=['sourceIPv4Address', 'destinationIPv4Address',
                         'protocolIdentifier'])
        c.run_pcap(cap)
        records = c.take()
        stats = c.stats
        self.assertGreater(len(records), 0)
        self.assertEqual(sum(r['packetDeltaCount'] for r in records),
                         stats['metered'])


if __name__ == '__main__':
    unittest.main()
