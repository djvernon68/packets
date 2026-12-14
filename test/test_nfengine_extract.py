"""nfengine's field extractor: what each front end reads from a packet.

The extractor fills one ``nf_pkt`` per packet with every value a flow
record can take from it, in network byte order (``extract.pxd``). These
tests pin the values against the IANA definitions, and fuzz all three
front ends the way ``test_reader_peek.py`` fuzzes ``peek_l4``: mutated and
truncated packets must never raise or misbehave, and where ``peek_l4`` (which
is pinned to the decoder) reports transport ports, the extractor must
report the same ones.
"""
import os
import random
import struct
import unittest

from packets.core.inetpkt import peek_l4
from packets.core.pcap import PCAPReader
from packets.nfengine import extract as ex
from packets.nfengine.extract import extract
from packets.nfengine.fields import FIELDS

from test_reader_peek import (auth_hdr, eth, frag6, hop_by_hop, ip4, ip6,
                              mpls, seed_frames, tcp, udp, vlan)

SRC6 = bytes.fromhex('fe800000000000000000000000000001')
DST6 = bytes.fromhex('fe800000000000000000000000000002')


def u(raw):
    return int.from_bytes(raw, 'big')


def tcp_flags(sport, dport, flags, doff=5, byte12_low=0, seq=1, ack=0,
              window=1024, urg=0, opts=b''):
    return struct.pack('!HHIIBBHHH', sport, dport, seq, ack,
                       (doff << 4) | byte12_low, flags, window, 0, urg) + opts


def ip6_tc(nh, payload, tc=0, label=0, hlim=64):
    first = 0x60000000 | (tc << 20) | label
    return (struct.pack('!IHBB', first, len(payload), nh, hlim) + SRC6 + DST6
            + payload)


def nflog(payload, family=2, indev=None, outdev=None, prefix=b'nfe\x00',
          order='='):
    """A LINKTYPE_NFLOG record. TLV lengths and types are in the reading
    host's byte order."""
    def tlv(kind, value):
        length = 4 + len(value)
        pad = (-length) % 4
        return struct.pack(order + 'HH', length, kind) + value + b'\x00' * pad
    body = tlv(1, struct.pack('!HBB', 0x0800, 0, 0))    # NFULA_PACKET_HDR
    body += tlv(10, prefix)                              # NFULA_PREFIX
    if indev is not None:
        body += tlv(4, struct.pack('!I', indev))
    if outdev is not None:
        body += tlv(5, struct.pack('!I', outdev))
    body += tlv(9, payload)                              # NFULA_PAYLOAD
    return struct.pack('!BBH', family, 0, 0) + body


class TestIPv4(unittest.TestCase):

    def test_tcp_fields(self):
        segment = tcp_flags(40000, 443, 0x12, doff=6, byte12_low=0x01,
                            seq=0x01020304, ack=0x0A0B0C0D, window=0xFFEE,
                            urg=7, opts=b'\x02\x04\x05\xb4')
        frame = eth(0x0800, ip4(6, segment + b'data'))
        result, v = extract(frame)
        self.assertEqual(result, ex.IPV4)
        self.assertEqual(v[8], b'\x0a\x00\x00\x01')
        self.assertEqual(v[12], b'\x0a\x00\x00\x02')
        self.assertEqual(u(v[4]), 6)
        self.assertEqual(u(v[60]), 4)
        self.assertEqual((u(v[7]), u(v[11])), (40000, 443))
        self.assertEqual((u(v[182]), u(v[183])), (40000, 443))
        self.assertEqual((u(v[180]), u(v[181])), (0, 0))
        self.assertEqual(u(v[184]), 0x01020304)
        self.assertEqual(u(v[185]), 0x0A0B0C0D)
        self.assertEqual(u(v[186]), 0xFFEE)
        self.assertEqual(u(v[187]), 7)
        self.assertEqual(u(v[188]), 24)                 # bytes, not words
        # IANA 6: the low nibble of byte 12 is kept, the data offset is not.
        self.assertEqual(u(v[6]), 0x0112)
        self.assertEqual(u(v[189]), 20)
        self.assertEqual(u(v[192]), 64)
        self.assertEqual(v['octets'], 20 + 24 + 4)
        self.assertEqual(u(v[190]), 48)
        self.assertEqual(v['tcp_end'], 0)
        self.assertEqual(v['status'], 0)
        self.assertEqual(v[56], b'\x02\x00\x00\x00\x00\x02')
        self.assertEqual(v[80], b'\x02\x00\x00\x00\x00\x01')
        self.assertEqual(u(v[58]), 0)

    def test_fin_and_rst_end_the_flow(self):
        for flags, ended in ((0x10, 0), (0x11, 1), (0x14, 1), (0x02, 0)):
            _, v = extract(eth(0x0800, ip4(6, tcp_flags(1, 2, flags))))
            self.assertEqual(v['tcp_end'], ended, hex(flags))

    def test_tos_dscp_precedence(self):
        hdr = bytearray(ip4(17, udp(1, 2)))
        hdr[1] = 0xB8                                   # EF: DSCP 46, prec 5
        _, v = extract(eth(0x0800, bytes(hdr)))
        self.assertEqual(u(v[5]), 0xB8)
        self.assertEqual(u(v[195]), 46)
        self.assertEqual(u(v[196]), 5)

    def test_udp(self):
        _, v = extract(eth(0x0800, ip4(17, udp(53, 40000, b'q'))))
        self.assertEqual((u(v[7]), u(v[11])), (53, 40000))
        self.assertEqual((u(v[180]), u(v[181])), (53, 40000))
        self.assertEqual((u(v[182]), u(v[183])), (0, 0))

    def test_sctp_dccp_and_udplite_use_the_generic_ports(self):
        for proto in (132, 33, 136):
            _, v = extract(eth(0x0800, ip4(proto, struct.pack('!HH', 7, 9)
                                           + b'\x00' * 8)))
            self.assertEqual((u(v[7]), u(v[11])), (7, 9), proto)
            self.assertEqual(u(v[180]), 0)

    def test_icmp(self):
        _, v = extract(eth(0x0800, ip4(1, b'\x03\x0d\x00\x00\x00\x00\x00\x00')))
        self.assertEqual(u(v[176]), 3)
        self.assertEqual(u(v[177]), 13)
        self.assertEqual(u(v[32]), 3 * 256 + 13)
        self.assertEqual((u(v[7]), u(v[11])), (0, 0))   # ICMP has no ports
        self.assertEqual(u(v[139]), 0)

    def test_fragments(self):
        first = eth(0x0800, ip4(17, udp(1, 2, b'x' * 16), frag=0x2000))
        later = eth(0x0800, ip4(17, udp(1, 2, b'x' * 16), frag=0x0003))
        df = eth(0x0800, ip4(17, udp(1, 2), frag=0x4000))
        _, v = extract(first)
        self.assertEqual(u(v[197]), 0x20)               # MF
        self.assertEqual((u(v[7]), u(v[11])), (1, 2))
        self.assertEqual(v['status'], 0)
        result, v = extract(later)
        self.assertEqual(result, ex.IPV4)
        self.assertEqual((u(v[7]), u(v[11])), (0, 0))
        self.assertEqual(v['status'], ex.ST_FRAGMENT)
        self.assertEqual(u(v[4]), 17)
        _, v = extract(df)
        self.assertEqual(u(v[197]), 0x40)               # DF

    def test_octets_are_the_ip_length_not_the_frame(self):
        frame = eth(0x0800, ip4(17, udp(1, 2))) + b'\x00' * 18   # padding
        _, v = extract(frame)
        self.assertEqual(v['octets'], 28)
        # A trailer is not read as transport bytes either.
        frame = eth(0x0800, ip4(6, b'', total_len=20) + tcp(1, 2))
        _, v = extract(frame)
        self.assertEqual(v['status'], ex.ST_NO_TRANSPORT)
        self.assertEqual(u(v[7]), 0)

    def test_zero_total_length_falls_back_to_the_wire_length(self):
        # A capture of a segmentation offload super-packet.
        frame = eth(0x0800, ip4(6, tcp(1, 2), total_len=0))
        _, v = extract(frame[:80], wirelen=14 + 9000)
        self.assertEqual(v['octets'], 9000)

    def test_header_problems(self):
        good = eth(0x0800, ip4(17, udp(1, 2)))
        # Cut short by the snap length, or short on the wire as well.
        self.assertEqual(extract(good[:30], wirelen=len(good))[0],
                         ex.TRUNCATED)
        self.assertEqual(extract(good[:30])[0], ex.MALFORMED)
        self.assertEqual(extract(eth(0x0800, ip4(17, udp(1, 2), ihl=4)))[0],
                         ex.MALFORMED)
        self.assertEqual(extract(eth(0x0800, ip4(17, udp(1, 2),
                                                 total_len=10)))[0],
                         ex.MALFORMED)
        v6nibble = eth(0x0800, b'\x65' + ip4(17, udp(3, 4))[1:])
        self.assertEqual(extract(v6nibble)[0], ex.MALFORMED)
        # A transport header that is not all there: metered, no ports.
        result, v = extract(eth(0x0800, ip4(6, tcp(1, 2)[:12])))
        self.assertEqual(result, ex.IPV4)
        self.assertEqual(v['status'], ex.ST_NO_TRANSPORT)
        result, v = extract(eth(0x0800, ip4(6, tcp(1, 2, doff=4))))
        self.assertEqual(v['status'], ex.ST_NO_TRANSPORT)


class TestIPv6(unittest.TestCase):

    def test_header_fields(self):
        frame = eth(0x86DD, ip6_tc(17, udp(546, 547), tc=0xB8,
                                   label=0xABCDE, hlim=255))
        result, v = extract(frame)
        self.assertEqual(result, ex.IPV6)
        self.assertEqual(v[27], SRC6)
        self.assertEqual(v[28], DST6)
        self.assertEqual(u(v[60]), 6)
        self.assertEqual(u(v[5]), 0xB8)
        self.assertEqual(u(v[195]), 46)
        self.assertEqual(u(v[196]), 5)
        self.assertEqual(u(v[31]), 0xABCDE)
        self.assertEqual(u(v[192]), 255)
        self.assertEqual(u(v[189]), 40)
        self.assertEqual(u(v[191]), 8)
        self.assertEqual(u(v[193]), 17)
        self.assertEqual(v['octets'], 48)
        self.assertEqual((u(v[7]), u(v[11])), (546, 547))
        self.assertEqual(v[8], b'\x00' * 4)

    def test_extension_headers_are_walked(self):
        inner = tcp(50000, 22)
        frame = eth(0x86DD, ip6(0, hop_by_hop(51, auth_hdr(6, inner))))
        _, v = extract(frame)
        self.assertEqual(u(v[193]), 0)          # the fixed header's
        self.assertEqual(u(v[4]), 6)            # the upper layer's
        self.assertEqual((u(v[7]), u(v[11])), (50000, 22))
        # Mobility (135) is walked too; the decoder stops there.
        mobility = bytes([17, 0]) + b'\x00' * 6
        _, v = extract(eth(0x86DD, ip6(135, mobility + udp(5, 6))))
        self.assertEqual((u(v[4]), u(v[7]), u(v[11])), (17, 5, 6))

    def test_esp_is_the_upper_layer(self):
        _, v = extract(eth(0x86DD, ip6(50, b'\x00' * 16)))
        self.assertEqual(u(v[4]), 50)
        self.assertEqual(v['status'], 0)

    def test_fragments(self):
        _, v = extract(eth(0x86DD, ip6(44, frag6(17, udp(1, 2), more=1))))
        self.assertEqual((u(v[4]), u(v[7]), u(v[11])), (17, 1, 2))
        self.assertEqual(u(v[197]), 0x20)
        _, v = extract(eth(0x86DD, ip6(44, frag6(17, udp(1, 2), offset=5))))
        self.assertEqual((u(v[4]), u(v[7])), (17, 0))
        self.assertEqual(v['status'], ex.ST_FRAGMENT)

    def test_chain_past_the_end(self):
        frame = eth(0x86DD, ip6(0, b'\x06\x05' + b'\x00' * 6))
        result, v = extract(frame)
        self.assertEqual(result, ex.IPV6)
        self.assertEqual(v['status'], ex.ST_NO_TRANSPORT)
        self.assertEqual(u(v[4]), 0)

    def test_icmpv6(self):
        _, v = extract(eth(0x86DD, ip6(58, b'\x87\x00' + b'\x00' * 22)))
        self.assertEqual(u(v[178]), 135)
        self.assertEqual(u(v[179]), 0)
        self.assertEqual(u(v[139]), 135 * 256)
        self.assertEqual(u(v[176]), 0)

    def test_jumbo_style_zero_payload_length(self):
        frame = eth(0x86DD, ip6(17, udp(9, 10), plen=0))
        _, v = extract(frame)
        self.assertEqual(v['octets'], 48)
        self.assertEqual(u(v[191]), 0)


class TestLinkLayers(unittest.TestCase):

    def test_vlan_tags(self):
        _, v = extract(vlan(0x0800, ip4(17, udp(1, 2)), tci=0x2064))
        self.assertEqual(u(v[58]), 100)                 # priority dropped
        qinq = eth(0x88A8, struct.pack('!HH', 200, 0x8100)
                   + struct.pack('!HH', 300, 0x0800) + ip4(17, udp(1, 2)))
        result, v = extract(qinq)
        self.assertEqual(result, ex.IPV4)
        self.assertEqual(u(v[58]), 200)                 # outermost
        self.assertEqual(u(v[7]), 1)
        three = eth(0x8100, struct.pack('!HH', 1, 0x8100)
                    + struct.pack('!HH', 2, 0x8100)
                    + struct.pack('!HH', 3, 0x0800) + ip4(17, udp(1, 2)))
        self.assertEqual(extract(three)[0], ex.NOT_IP)

    def test_mpls(self):
        frame = eth(0x8847, mpls(16, mpls(17, ip4(17, udp(53, 4000)),
                                          bottom=1), bottom=0))
        result, v = extract(frame)
        self.assertEqual(result, ex.IPV4)
        self.assertEqual(u(v[11]), 4000)
        pseudowire = eth(0x8847, mpls(16, eth(0x0800, ip4(17, udp(1, 2)))))
        self.assertEqual(extract(pseudowire)[0], ex.NOT_IP)

    def test_not_ip(self):
        self.assertEqual(extract(seed_frames()['arp'])[0], ex.NOT_IP)
        self.assertEqual(extract(b'')[0], ex.NOT_IP)
        self.assertEqual(extract(b'\x00' * 13)[0], ex.NOT_IP)

    def test_raw_ip(self):
        for linktype in (ex.LINKTYPE_RAW, ex.LINKTYPE_RAW_IANA,
                         ex.LINKTYPE_IPV4, ex.LINKTYPE_IPV6):
            result, v = extract(ip4(17, udp(1, 2)), linktype=linktype)
            self.assertEqual(result, ex.IPV4)
            self.assertEqual(v[56], b'\x00' * 6)
        result, _ = extract(ip6(17, udp(1, 2)), linktype=ex.LINKTYPE_RAW)
        self.assertEqual(result, ex.IPV6)
        self.assertRaises(ValueError, extract, b'', linktype=113)

    def test_nflog(self):
        record = nflog(ip4(6, tcp(1234, 80)), outdev=3, indev=0)
        result, v = extract(record, linktype=ex.LINKTYPE_NFLOG)
        self.assertEqual(result, ex.IPV4)
        self.assertEqual(v['out_ifindex'], 3)
        self.assertEqual(v['in_ifindex'], 0)
        self.assertEqual((u(v[7]), u(v[11])), (1234, 80))
        self.assertEqual(v[56], b'\x00' * 6)
        self.assertEqual(v['octets'], 40)
        six = nflog(ip6(17, udp(1, 2)), family=10, outdev=0x01020304)
        result, v = extract(six, linktype=ex.LINKTYPE_NFLOG)
        self.assertEqual(result, ex.IPV6)
        self.assertEqual(v['out_ifindex'], 0x01020304)

    def test_nflog_without_a_payload_or_with_a_bad_version(self):
        record = nflog(ip4(17, udp(1, 2)))
        cut = record[:record.index(ip4(17, udp(1, 2))) - 4]
        self.assertEqual(extract(cut, linktype=ex.LINKTYPE_NFLOG)[0],
                         ex.NOT_IP)
        bad = record[:1] + b'\x01' + record[2:]
        self.assertEqual(extract(bad, linktype=ex.LINKTYPE_NFLOG)[0],
                         ex.NOT_IP)

    def test_nflog_payload_cut_by_the_snap_length(self):
        record = nflog(ip4(17, udp(1, 2, b'x' * 100)))
        result, v = extract(record[:-90], linktype=ex.LINKTYPE_NFLOG)
        self.assertEqual(result, ex.IPV4)
        self.assertEqual(v['octets'], 128)
        self.assertEqual(u(v[11]), 2)


class TestLayout(unittest.TestCase):

    def test_every_packet_field_is_a_catalogued_element_at_its_length(self):
        for element_id, (offset, width) in ex.PACKET_FIELDS.items():
            self.assertEqual(width, FIELDS[element_id].default_length,
                             element_id)
            self.assertLessEqual(offset + width, ex.PACKET_SIZE)

    def test_fields_do_not_overlap(self):
        spans = sorted(ex.PACKET_FIELDS.values())
        for (a, wa), (b, _) in zip(spans, spans[1:]):
            self.assertLessEqual(a + wa, b)


# ------------------------------------------------------------------ fuzzing

def corpus():
    frames = [(ex.LINKTYPE_ETHERNET, f) for f in seed_frames().values()]
    frames += [
        (ex.LINKTYPE_ETHERNET,
         eth(0x86DD, ip6(44, frag6(6, tcp(1, 2), more=1)))),
        (ex.LINKTYPE_ETHERNET,
         eth(0x86DD, ip6_tc(58, b'\x80\x00' + b'\x00' * 6, tc=3))),
        (ex.LINKTYPE_ETHERNET,
         eth(0x0800, ip4(1, b'\x08\x00' + b'\x00' * 6))),
        (ex.LINKTYPE_ETHERNET,
         eth(0x88A8, struct.pack('!HH', 5, 0x8100)
             + struct.pack('!HH', 6, 0x86DD) + ip6(17, udp(1, 2)))),
        (ex.LINKTYPE_NFLOG, nflog(ip4(6, tcp(1, 2)), outdev=2)),
        (ex.LINKTYPE_NFLOG, nflog(ip6(0, hop_by_hop(17, udp(3, 4))),
                                  family=10, indev=1, outdev=2)),
        (ex.LINKTYPE_RAW, ip4(17, udp(1, 2))),
        (ex.LINKTYPE_RAW, ip6(43, bytes([6, 0]) + b'\x00' * 6 + tcp(1, 2))),
    ]
    return frames


class TestFuzz(unittest.TestCase):

    def check(self, linktype, data, label):
        result, v = extract(data, linktype=linktype)
        self.assertIn(result, (ex.NOT_IP, ex.IPV4, ex.IPV6, ex.MALFORMED,
                               ex.TRUNCATED), label)
        self.assertEqual(extract(data, linktype=linktype), (result, v), label)
        if result not in (ex.IPV4, ex.IPV6):
            return
        self.assertEqual(u(v[60]), result, label)
        self.assertGreater(v['octets'], 0, label)
        if result == ex.IPV4:
            self.assertEqual(v[27], b'\x00' * 16, label)
        else:
            self.assertEqual(v[8], b'\x00' * 4, label)
            self.assertEqual(u(v[189]), 40, label)
        if v['status'] & (ex.ST_FRAGMENT | ex.ST_NO_TRANSPORT):
            self.assertEqual((u(v[7]), u(v[11])), (0, 0), label)
        if linktype == ex.LINKTYPE_ETHERNET and not v['status']:
            # peek_l4 is pinned to the decoder. Where it finds UDP or TCP
            # ports in the same layer, they are the extractor's.
            l4 = peek_l4(data)
            if l4 is not None and l4[0] == u(v[4]):
                self.assertEqual((u(v[7]), u(v[11])), l4[1:], label)

    def test_every_truncation(self):
        for linktype, frame in corpus():
            for k in range(len(frame) + 1):
                self.check(linktype, frame[:k], '%s[:%d] %s' % (
                    linktype, k, frame.hex()))

    def test_mutation(self):
        rng = random.Random(20261214)
        frames = corpus()
        for i in range(30000):
            linktype, frame = frames[rng.randrange(len(frames))]
            buf = bytearray(frame)
            for _ in range(rng.randint(1, 4)):
                buf[rng.randrange(min(len(buf), 96))] = rng.randrange(256)
            cut = len(buf) if rng.random() < 0.7 else rng.randrange(
                len(buf) + 1)
            data = bytes(buf[:cut])
            self.check(linktype, data, 'mutation %d: %s' % (i, data.hex()))

    def test_random_bytes(self):
        rng = random.Random(7)
        for i in range(5000):
            data = bytes(rng.randrange(256) for _ in range(rng.randrange(80)))
            for linktype in (ex.LINKTYPE_ETHERNET, ex.LINKTYPE_NFLOG,
                             ex.LINKTYPE_RAW):
                self.check(linktype, data, 'random %d' % i)

    def test_agrees_with_peek_on_a_capture(self):
        cap = os.path.join(os.path.dirname(__file__), 'igmp_v2.pcap')
        n = 0
        for ts, hdr, data in PCAPReader(filename=cap):
            self.check(ex.LINKTYPE_ETHERNET, data, 'frame %d' % n)
            n += 1
        self.assertGreater(n, 0)


if __name__ == '__main__':
    unittest.main()
