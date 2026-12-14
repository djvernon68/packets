"""nfengine's encoder: NetFlow v5, v9 and IPFIX messages from the cache.

Every message is checked by decoding it with ``packets.protos.netflow``
and comparing the records with the ones the cache keeps for ``take()``,
which are worked out in Python from the same entries. So a test fails if
the C encoder and the cache's own view of a flow disagree in any field.
"""
import collections
import random
import struct
import unittest

from packets.nfengine.cache import FlowCache
from packets.nfengine.export import ExportStream
from packets.nfengine.fields import FIELDS, FIELDS_BY_NAME, COLLECT, Group
from packets.nfengine.records import (NETFLOW_ORIGINAL, OPTIONS,
                                      TemplateIds, layout_template_id)
from packets.protos.netflow import Netflow, NetflowDecodeContext

from test_reader_peek import eth, ip4, ip6, udp
from test_nfengine_cache import S, T0, FIVE_TUPLE, addr, tcp4, udp4
from test_nfengine_extract import nflog, tcp_flags

EXPORTER = '192.0.2.1'

# Every per-packet and accumulated field a v4 record can collect, and the
# engine's own data-record fields.
V4_COLLECT = [spec.name for spec in sorted(FIELDS.values(),
                                           key=lambda s: s.element_id)
              if COLLECT in spec.uses and spec.group is not Group.REJECTED
              and spec.element_id not in (27, 28, 31, 139, 178, 179, 191,
                                          193, 131)]


def decode(messages, version=None):
    """Every message decoded in order on one context, and its records."""
    context = NetflowDecodeContext()
    packets = []
    for message in messages:
        packet = Netflow(message, context=context, exporter=EXPORTER)
        if version is not None:
            assert packet.version == version, packet.version
        packets.append(packet)
    return packets


def data_fields(packets):
    """The data records' fields by name, in order, without the (pen, id)
    duplicates."""
    out = []
    for packet in packets:
        for record in packet.records:
            out.append({k: v for k, v in record.fields.items()
                        if isinstance(k, str)})
    return out


def sets(message, version):
    """(set id, length) of each set or FlowSet in a v9/IPFIX message."""
    offset = 20 if version == 9 else 16
    out = []
    while offset < len(message):
        set_id, length = struct.unpack_from('!HH', message, offset)
        out.append((set_id, length))
        offset += length
    assert offset == len(message)
    return out


def traffic(rng, count, keys=60):
    now = T0
    for _ in range(count):
        now += rng.randrange(S // 5)
        key = rng.randrange(keys)
        if rng.random() < 0.5:
            frame = udp4(sport=key, src=key % 9, size=rng.randrange(300),
                         ttl=rng.randrange(1, 255), tos=rng.randrange(256))
        else:
            flags = rng.choice((0x02, 0x10, 0x18, 0x11, 0x04))
            frame = eth(0x0800, ip4(6, tcp_flags(key, 443, flags,
                                                 seq=rng.getrandbits(32))
                                    + b'z' * rng.randrange(200)))
        yield now, frame


class TestRoundTrip(unittest.TestCase):

    def run_streams(self, collect, streams, seed=1, count=3000, **kwargs):
        kwargs.setdefault('observation_point_id', 77)
        kwargs.setdefault('ingress_interface', 3)
        cache = FlowCache(FIVE_TUPLE, collect, exporters=streams, seed=seed,
                          inactive=2, active=10, end_delay=0.5, **kwargs)
        rng = random.Random(seed)
        next_scan = T0
        for now, frame in traffic(rng, count):
            cache.offer(frame, now)
            if now >= next_scan:
                cache.expire(now)
                next_scan = now + S // 10
        cache.flush()
        return cache, cache.take()

    def test_every_field_v9_and_ipfix(self):
        streams = [ExportStream(9, domain_id=5, mtu=700,
                                exporting_process_id=42,
                                exporter_address=EXPORTER),
                   ExportStream(10, domain_id=6, mtu=1500,
                                exporting_process_id=43,
                                exporter_address=EXPORTER)]
        cache, expected = self.run_streams(V4_COLLECT, streams)
        self.assertGreater(len(expected), 500)
        for stream in streams:
            messages = stream.take()
            got = data_fields(decode(messages, stream.version))
            self.assertEqual(len(got), len(expected), stream.version)
            for want, have in zip(expected, got):
                extra = {'observationDomainId': stream.domain_id,
                         'exportingProcessId': stream.exporting_process_id,
                         'exporterIPv4Address': EXPORTER}
                self.assertEqual(have, dict(want, **extra), stream.version)
            for message in messages:
                self.assertLessEqual(len(message), stream.max_length)

    def test_ipv6_record(self):
        stream = ExportStream(10, domain_id=1,
                              exporter_address='2001:db8::1')
        collect = ['octetDeltaCount', 'packetDeltaCount', 'nextHeaderIPv6',
                   'payloadLengthIPv6', 'exporterIPv6Address',
                   'flowEndReason']
        cache = FlowCache(['sourceIPv6Address', 'destinationIPv6Address',
                           'protocolIdentifier', 'icmpTypeCodeIPv6',
                           'flowLabelIPv6'],
                          collect, exporters=[stream], seed=1, ip_version=6)
        cache.offer(eth(0x86DD, ip6(17, udp(1, 2))), T0)
        cache.offer(eth(0x86DD, ip6(58, b'\x80\x00' + b'\x00' * 6)), T0 + 1)
        cache.flush()
        expected = cache.take()
        got = data_fields(decode(stream.take()))
        self.assertEqual(got, [dict(r, exporterIPv6Address='2001:db8::1')
                               for r in expected])
        self.assertEqual(got[1]['icmpTypeCodeIPv6'], 128 * 256)

    def test_reduced_size_fields(self):
        stream = ExportStream(10)
        collect = [['octetDeltaCount', 2], ['packetDeltaCount', 1],
                   ['minimumIpTotalLength', 1], ['maximumIpTotalLength', 1],
                   ['tcpControlBits', 1], ['tcpSequenceNumber', 2],
                   ['ingressInterface', 2], 'flowEndReason']
        cache = FlowCache(FIVE_TUPLE, collect, exporters=[stream], seed=1,
                          ingress_interface=70000)
        cache.offer(tcp4(0x02, size=400, seq=0x12345678), T0)
        ack_ae = eth(0x0800, ip4(6, tcp_flags(40000, 80, 0x10,
                                              byte12_low=1, seq=5)))
        cache.offer(ack_ae, T0 + 1)                     # AE bit + ACK
        cache.flush()
        record, = data_fields(decode(stream.take()))
        self.assertEqual(record['octetDeltaCount'], 440 + 40)
        self.assertEqual(record['packetDeltaCount'], 2)
        self.assertEqual(record['minimumIpTotalLength'], 40)
        self.assertEqual(record['maximumIpTotalLength'], 255)   # saturated
        self.assertEqual(record['tcpControlBits'], 0x12)        # low byte
        self.assertEqual(record['tcpSequenceNumber'], 0xFFFF)   # saturated
        self.assertEqual(record['ingressInterface'], 0)         # unknown

    def test_flow_ids_are_unique_and_survive_a_split(self):
        stream = ExportStream(10)
        cache = FlowCache(['sourceTransportPort'],
                          ['flowId', 'packetDeltaCount', 'flowEndReason'],
                          exporters=[stream], seed=1, active=5)
        for second in range(12):
            cache.offer(udp4(sport=1), T0 + second * S)
            cache.offer(udp4(sport=2), T0 + second * S)
            cache.expire(T0 + second * S)
        cache.flush()
        records = data_fields(decode(stream.take()))
        ids = collections.defaultdict(set)
        for record in records:
            ids[record['sourceTransportPort']].add(record['flowId'])
        self.assertEqual(len(ids[1]), 1)
        self.assertEqual(len(ids[2]), 1)
        self.assertNotEqual(ids[1], ids[2])
        self.assertGreater(len(records), 2)

    def test_local_origin_direction_and_interfaces(self):
        stream = ExportStream(9)
        cache = FlowCache(FIVE_TUPLE, ['ingressInterface', 'egressInterface',
                                       'flowDirection', 'packetDeltaCount'],
                          exporters=[stream], seed=1, ingress_interface=4)
        cache.offer(nflog(ip4(17, udp(5, 6)), outdev=9), T0,
                    linktype=239)
        cache.offer(udp4(), T0)
        cache.flush()
        records = data_fields(decode(stream.take()))
        by_port = {r['sourceTransportPort']: r for r in records}
        self.assertEqual((by_port[5]['ingressInterface'],
                          by_port[5]['egressInterface'],
                          by_port[5]['flowDirection']), (0, 9, 1))
        self.assertEqual((by_port[1000]['ingressInterface'],
                          by_port[1000]['flowDirection']), (4, 0))


class TestMessages(unittest.TestCase):

    def cache(self, streams, collect=('packetDeltaCount', 'flowEndReason'),
              **kwargs):
        return FlowCache(['sourceTransportPort', 'destinationTransportPort'],
                         list(collect), exporters=streams, seed=1, **kwargs)

    def test_ipfix_sequence_counts_data_records(self):
        stream = ExportStream(10, mtu=300)
        cache = self.cache([stream])
        for port in range(100):
            cache.offer(udp4(sport=port), T0)
        cache.flush()
        total = 0
        for packet in decode(stream.take(), 10):
            self.assertEqual(packet.header.sequence, total)
            total += len(packet.records)
        self.assertEqual(total, 100)
        self.assertEqual(stream.stats['sequence'], 100)

    def test_v9_sequence_counts_messages(self):
        stream = ExportStream(9, mtu=300)
        cache = self.cache([stream])
        for port in range(100):
            cache.offer(udp4(sport=port), T0)
        cache.flush()
        packets = decode(stream.take(), 9)
        self.assertEqual([p.header.sequence for p in packets],
                         list(range(len(packets))))
        for packet in packets:
            # Count: every record, templates included (RFC 3954 5.1).
            templates = sum(len(fs.templates or [])
                            for fs in packet.flowsets)
            self.assertEqual(packet.header.count,
                             templates + len(packet.records))

    def test_two_writers_share_one_sequence(self):
        stream = ExportStream(10, mtu=400)
        first = self.cache([stream])
        second = self.cache([stream])
        for port in range(50):
            first.offer(udp4(sport=port), T0 + port)
            second.offer(udp4(sport=port + 1000), T0 + port)
            if port % 7 == 0:
                first.expire(T0 + port)
                second.expire(T0 + port)
        first.flush()
        second.flush()
        spans = []
        for packet in decode(stream.take(), 10):
            if packet.records:
                spans.append((packet.header.sequence, len(packet.records)))
        spans.sort()
        at = 0
        for sequence, count in spans:
            self.assertEqual(sequence, at)
            at += count
        self.assertEqual(at, 100)

    def test_messages_fit_the_mtu(self):
        for version, mtu, ipv6 in ((9, 576, False), (10, 576, True),
                                   (10, 9000, False)):
            stream = ExportStream(version, mtu=mtu, ipv6=ipv6)
            cache = self.cache([stream], collect=V4_COLLECT[:16])
            for port in range(400):
                cache.offer(udp4(sport=port), T0)
            cache.flush()
            limit = mtu - (40 if ipv6 else 20) - 8
            messages = stream.take()
            self.assertEqual(stream.max_length, limit)
            for message in messages:
                self.assertLessEqual(len(message), limit)
            self.assertEqual(len(data_fields(decode(messages))), 400)

    def test_v9_flowsets_are_padded(self):
        stream = ExportStream(9)
        # Options templates are 6 + 4n bytes: padding needed.
        stream.send_options('metering-statistics', [
            {'exportedMessageTotalCount': 1,
             'exportedFlowRecordTotalCount': 1,
             'exportedOctetTotalCount': 1}], T0)
        cache = self.cache([stream], collect=['ipTTL'])
        for port in range(7):
            cache.offer(udp4(sport=port), T0)
        cache.flush()
        for message in stream.take():
            for set_id, length in sets(message, 9):
                self.assertEqual(length % 4, 0, set_id)

    def test_templates_go_first_and_twice(self):
        for version in (9, 10):
            stream = ExportStream(version)
            cache = self.cache([stream])
            cache.offer(udp4(), T0)
            cache.flush()
            first, second = stream.take()
            template_set = 0 if version == 9 else 2
            self.assertEqual([s for s, _ in sets(first, version)],
                             [template_set])
            self.assertEqual(sets(second, version)[0][0], template_set)
            self.assertGreaterEqual(sets(second, version)[1][0], 256)

    def test_templates_are_refreshed_on_time(self):
        stream = ExportStream(10, template_timeout=30)
        cache = self.cache([stream], inactive=1)
        with_template = []
        for second in range(0, 200, 2):
            cache.offer(udp4(sport=second), T0 + second * S)
            cache.expire(T0 + second * S)
            for message in stream.take():
                if 2 in [s for s, _ in sets(message, 10)]:
                    with_template.append(second)
        gaps = [b - a for a, b in zip(with_template[1:], with_template[2:])]
        self.assertTrue(gaps and all(g == 30 for g in gaps), gaps)

    def test_v9_templates_every_n_messages(self):
        stream = ExportStream(9, template_packets=5, template_timeout=10**6)
        cache = self.cache([stream], inactive=1)
        for second in range(40):
            cache.offer(udp4(sport=second), T0 + second * S)
            cache.expire(T0 + second * S)
        flags = [0 in [s for s, _ in sets(m, 9)] for m in stream.take()]
        # The template message, then a template every fifth message.
        positions = [i for i, f in enumerate(flags) if f]
        self.assertEqual(positions[:4], [0, 1, 6, 11])

    def test_idle_writer_still_refreshes(self):
        stream = ExportStream(10, template_timeout=10)
        cache = self.cache([stream])
        cache.offer(udp4(), T0)
        cache.flush()
        stream.take()
        cache.expire(T0 + 5 * S)
        self.assertEqual(stream.take(), [])
        cache.expire(T0 + 11 * S)
        message, = stream.take()
        self.assertEqual([s for s, _ in sets(message, 10)], [2])

    def test_send_failures_are_counted(self):
        stream = ExportStream(10)
        cache = self.cache([stream], collect=['packetDeltaCount',
                                              'octetDeltaCount'])
        cache.offer(udp4(), T0)
        cache.flush()                    # templates + first data message
        stream.take()
        for port in range(3):
            cache.offer(udp4(sport=port + 1), T0 + 5 * S)
            cache.offer(udp4(sport=port + 1), T0 + 5 * S)
        stream._fail_next(1)
        cache.flush()
        stats = stream.stats
        self.assertEqual(stats['not_sent_flows'], 3)
        self.assertEqual(stats['not_sent_packets'], 6)
        self.assertEqual(stats['not_sent_octets'], 6 * 28)
        self.assertEqual(stats['first_drop'], T0 + 5 * S)
        self.assertEqual(stats['sequence'], 4)       # the gap is visible
        self.assertEqual(stats['records'], 1)
        self.assertEqual(stream.take(), [])
        self.assertEqual(cache.writers[0].stats['records'], 1)

    def test_delta_times_count_back_from_the_header(self):
        stream = ExportStream(10)
        cache = self.cache([stream], collect=['flowStartDeltaMicroseconds',
                                              'flowEndDeltaMicroseconds'])
        cache.offer(udp4(), T0 + 300 * 10**6)
        cache.offer(udp4(), T0 + S + 700 * 10**6)
        cache.expire(T0 + 40 * S + 999 * 10**6)
        expected = cache.take()
        packets = decode(stream.take())
        self.assertEqual(data_fields(packets), expected)
        header = packets[-1].header.export_time
        self.assertEqual(header, T0 // S + 40)
        self.assertEqual(expected[0]['flowEndDeltaMicroseconds'],
                         39 * 10**6 - 700000)

    def test_template_ids(self):
        layout = [(0, 8, 4), (0, 12, 4), (0, 1, 8)]
        first = layout_template_id(layout)
        self.assertEqual(first, layout_template_id(layout))
        self.assertTrue(256 <= first <= 65535)
        self.assertNotEqual(first, layout_template_id(layout[::-1]))
        self.assertNotEqual(first, layout_template_id(
            [(0, 8, 4), (0, 12, 4), (0, 1, 4)]))
        self.assertNotEqual(first, layout_template_id(layout, 1, True))
        # A collision takes the next free ID, and a saved mapping is kept.
        other = [(0, 4, 1)]
        ids = TemplateIds({(False, 0, tuple(other)): first})
        self.assertEqual(ids.get(other), first)
        self.assertEqual(ids.get(layout), first + 1)
        self.assertEqual(ids.get(layout), first + 1)
        self.assertRaises(ValueError, TemplateIds,
                          {(False, 0, ((0, 1, 1),)): 300,
                           (False, 0, ((0, 2, 1),)): 300})

    def test_same_layout_same_id_on_every_stream(self):
        ids = []
        for domain in (1, 2):
            stream = ExportStream(10, domain_id=domain)
            cache = self.cache([stream])
            ids.append(cache.writers[0].template_id)
        self.assertEqual(ids[0], ids[1])

    def test_bad_streams(self):
        for kwargs in ({'version': 8}, {'version': 10, 'mtu': 100},
                       {'version': 10, 'domain_id': -1},
                       {'version': 10, 'template_timeout': 0},
                       {'version': 10, 'exporter_address': 'nope'}):
            self.assertRaises((ValueError, OSError), ExportStream, **kwargs)
        for collect in (['exportingProcessId'], ['exporterIPv4Address'],
                        ['exporterIPv6Address']):
            stream = ExportStream(10, exporter_address=EXPORTER)
            if collect == ['exporterIPv4Address']:
                stream = ExportStream(10)
            self.assertRaises(ValueError, self.cache, [stream],
                              collect=collect)

    def test_record_too_big_for_the_mtu(self):
        stream = ExportStream(10, mtu=284)
        self.assertRaises(ValueError, self.cache, [stream],
                          collect=V4_COLLECT)


class TestV5(unittest.TestCase):

    def cache(self, stream, **kwargs):
        return FlowCache(*NETFLOW_ORIGINAL, exporters=[stream], seed=1,
                         ip_version=4, **kwargs)

    def test_fixed_record(self):
        stream = ExportStream(5, engine_type=1, engine_id=2,
                              uptime_base=T0 - 10 * S)
        cache = self.cache(stream, ingress_interface=7)
        cache.offer(tcp4(0x02, sport=1234, dport=80, size=10), T0 + S)
        cache.offer(tcp4(0x18, sport=1234, dport=80, size=10), T0 + 2 * S)
        icmp = eth(0x0800, ip4(1, b'\x03\x0d' + b'\x00' * 6))
        cache.offer(icmp, T0 + 3 * S)
        cache.expire(T0 + 30 * S + 250 * 10**6)
        packet, = decode(stream.take(), 5)
        header = packet.header
        self.assertEqual((header.count, header.engine_type,
                          header.engine_id, header.sampling_interval),
                         (2, 1, 2, 0))
        self.assertEqual(header.unix_secs, T0 // S + 30)
        self.assertEqual(header.unix_nsecs, 250 * 10**6)
        self.assertEqual(header.sys_uptime, 40250)
        self.assertEqual(header.flow_sequence, 0)
        tcp, icmp = sorted(packet.records, key=lambda r: r.protocol,
                           reverse=True)
        self.assertEqual((tcp.src_addr, tcp.dst_addr, tcp.next_hop),
                         ('10.0.0.1', '10.0.0.2', '0.0.0.0'))
        self.assertEqual((tcp.src_port, tcp.dst_port), (1234, 80))
        self.assertEqual((tcp.packets, tcp.octets), (2, 100))
        self.assertEqual((tcp.first, tcp.last), (11000, 12000))
        self.assertEqual((tcp.tcp_flags, tcp.protocol, tcp.tos),
                         (0x1A, 6, 0))
        self.assertEqual((tcp.input_snmp, tcp.output_snmp), (7, 0))
        self.assertEqual((tcp.src_as, tcp.dst_as, tcp.src_mask,
                          tcp.dst_mask), (0, 0, 0, 0))
        # ICMP: type * 256 + code in the destination port, as v5 routers
        # do.
        self.assertEqual((icmp.src_port, icmp.dst_port), (0, 3 * 256 + 13))

    def test_thirty_records_at_most(self):
        stream = ExportStream(5)
        cache = self.cache(stream)
        for port in range(95):
            cache.offer(udp4(sport=port), T0)
        cache.flush()
        packets = decode(stream.take(), 5)
        self.assertEqual([len(p.records) for p in packets], [30, 30, 30, 5])
        self.assertEqual([p.header.flow_sequence for p in packets],
                         [0, 30, 60, 90])
        small = ExportStream(5, mtu=1300)
        cache = self.cache(small)
        for port in range(30):
            cache.offer(udp4(sport=port), T0)
        cache.flush()
        self.assertEqual([len(p.records) for p in decode(small.take())],
                         [26, 4])

    def test_interface_too_big_for_v5_is_zero(self):
        stream = ExportStream(5)
        cache = self.cache(stream, ingress_interface=70000)
        cache.offer(udp4(), T0)
        cache.flush()
        record, = decode(stream.take())[0].records
        self.assertEqual(record.input_snmp, 0)

    def test_only_netflow_original_and_ipv4(self):
        self.assertRaises(ValueError, FlowCache, FIVE_TUPLE,
                          ['packetDeltaCount'], ip_version=4,
                          exporters=[ExportStream(5)])
        self.assertRaises(ValueError, FlowCache, *NETFLOW_ORIGINAL,
                          exporters=[ExportStream(5)])


class TestOptions(unittest.TestCase):

    def options(self, stream, kind, rows):
        stream.send_options(kind, rows, T0 + 7 * S)
        packets = decode(stream.take(), stream.version)
        return [{k: v for k, v in r.fields.items() if not isinstance(k, str)}
                for p in packets for r in p.records]

    def test_metering_statistics(self):
        for version in (9, 10):
            stream = ExportStream(version, domain_id=9)
            got = self.options(stream, 'metering-statistics', [
                {'meteringProcessId': 3, 'exportedMessageTotalCount': 10,
                 'exportedFlowRecordTotalCount': 200,
                 'exportedOctetTotalCount': 9000}])
            self.assertEqual(len(got), 1)
            self.assertEqual(got[0][(0, 41)], 10)
            self.assertEqual(got[0][(0, 42)], 200)
            self.assertEqual(got[0][(0, 40)], 9000)
            if version == 10:
                self.assertEqual(got[0][(0, 149)], 9)
                self.assertEqual(got[0][(0, 143)], 3)
            else:
                # Scope type 1 (System), which the decoder numbers as 1.
                self.assertEqual(got[0][(0, 1)], 9)

    def test_reliability_times_only_when_measured(self):
        stream = ExportStream(10)
        stream.send_options('metering-reliability', [
            {'meteringProcessId': 1, 'ignoredPacketTotalCount': 0},
            {'meteringProcessId': 2, 'ignoredPacketTotalCount': 5,
             'firstIgnored': T0 + 1500 * 10**6, 'lastIgnored': T0 + 2 * S}],
            T0)
        packets = decode(stream.take(), 10)
        templates = set()
        rows = {}
        for packet in packets:
            for flowset in packet.flowsets:
                for template in flowset.templates or []:
                    templates.add(template.template_id)
            for record in packet.records:
                rows[record.fields[(0, 143)]] = record.fields
        self.assertEqual(len(templates), 2)
        self.assertNotIn((0, 323), rows[1])
        self.assertEqual(rows[2][(0, 164)], 5)
        self.assertEqual(rows[2][(0, 323)], (T0 + 2 * S) // 10**6)

    def test_exporting_reliability_and_flow_keys(self):
        stream = ExportStream(10)
        cache = FlowCache(FIVE_TUPLE, ['packetDeltaCount'],
                          exporters=[stream], seed=1)
        writer, = cache.writers
        keys = writer.flow_keys()
        self.assertEqual(keys['flowKeyIndicator'], 0b11111)
        got = self.options(stream, 'flow-keys', [keys])
        self.assertEqual(got, [{(0, 145): writer.template_id,
                                (0, 173): 0b11111}])
        got = self.options(stream, 'exporting-reliability', [
            {'exportingProcessId': 8, 'notSentFlowTotalCount': 1,
             'notSentPacketTotalCount': 2, 'notSentOctetTotalCount': 3}])
        self.assertEqual(got[0][(0, 144)], 8)
        self.assertEqual(got[0][(0, 168)], 3)

    def test_interface_table(self):
        rows = [{'ingressInterface': 2, 'interfaceName': 'eth0',
                 'interfaceDescription': 'uplink to core'},
                {'ingressInterface': 3, 'interfaceName': 'eth1.200'}]
        stream = ExportStream(10)
        got = self.options(stream, 'interface-table', rows)
        named = {r[(0, 10)]: r for r in got}
        self.assertEqual(named[2][(0, 82)], 'eth0')
        self.assertEqual(named[2][(0, 83)], 'uplink to core')
        self.assertEqual(named[3][(0, 82)], 'eth1.200')
        self.assertNotIn((0, 83), named[3])
        stream = ExportStream(9)
        stream.send_options('interface-table', rows[:1], T0)
        message, = stream.take()
        # Fixed lengths in v9, zero padded: 32 and 64 bytes.
        self.assertIn(b'eth0' + b'\x00' * 28, message)
        self.assertIn(b'uplink to core' + b'\x00' * 50, message)

    def test_options_share_the_sequence(self):
        stream = ExportStream(10)
        cache = FlowCache(FIVE_TUPLE, ['packetDeltaCount'],
                          exporters=[stream], seed=1)
        cache.offer(udp4(), T0)
        cache.flush()
        stream.send_options('flow-keys', [cache.writers[0].flow_keys()], T0)
        cache.offer(udp4(sport=2), T0)
        cache.flush()
        sequences = [p.header.sequence for p in decode(stream.take())]
        self.assertEqual(sequences, [0, 0, 1, 2])

    def test_many_rows_split_across_messages(self):
        stream = ExportStream(10, mtu=300)
        rows = [{'ingressInterface': i, 'interfaceName': 'if%03d' % i}
                for i in range(100)]
        self.assertGreater(stream.send_options('interface-table', rows, T0),
                           1)
        messages = stream.take()
        for message in messages:
            self.assertLessEqual(len(message), stream.max_length)
        self.assertEqual(sum(len(p.records) for p in decode(messages)), 100)

    def test_unsupported(self):
        self.assertRaises(ValueError, ExportStream(9).send_options,
                          'flow-keys', [], T0)
        self.assertRaises(ValueError, ExportStream(10).send_options,
                          'sampling', [], T0)
        self.assertRaises(ValueError, ExportStream(5).send_options,
                          'metering-statistics', [], T0)


if __name__ == '__main__':
    unittest.main()
