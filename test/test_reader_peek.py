"""PCAPReader/PCAPSocket header=False, and peek_l4.

Both exist so that a loop over a capture pays only for what it uses: the
header dict it never reads, and the full decode of frames it discards.
"""
import os
import random
import socket as _socket
import struct
import tempfile
import time
import unittest
from array import array

import packets.core.pcap as _pcap
from packets.core.inetpkt import Ethernet, peek_l4
from packets.core.pcap import PCAPReader, PCAPWriter, list_devices


# ------------------------------------------------------------ frame builders
MAC_A = b'\x02\x00\x00\x00\x00\x01'
MAC_B = b'\x02\x00\x00\x00\x00\x02'


def eth(etype, payload, dst=MAC_A, src=MAC_B):
    return dst + src + struct.pack('!H', etype) + payload


def vlan(etype, payload, tci=100):
    return eth(0x8100, struct.pack('!HH', tci, etype) + payload)


def ip4(proto, payload, ihl=5, total_len=None, frag=0, opts=b''):
    if total_len is None:
        total_len = ihl * 4 + len(payload)
    hdr = struct.pack('!BBHHHBBH4s4s', 0x40 | ihl, 0, total_len, 1, frag,
                      64, proto, 0, b'\x0a\x00\x00\x01', b'\x0a\x00\x00\x02')
    return hdr + opts + payload


def udp(sport, dport, payload=b'', ulen=None):
    if ulen is None:
        ulen = 8 + len(payload)
    return struct.pack('!HHHH', sport, dport, ulen, 0) + payload


def tcp(sport, dport, payload=b'', doff=5, opts=b''):
    return struct.pack('!HHIIHHHH', sport, dport, 1, 0, (doff << 12) | 0x18,
                       1024, 0, 0) + opts + payload


def ip6(nh, payload, plen=None):
    if plen is None:
        plen = len(payload)
    return (struct.pack('!IHBB', 0x60000000, plen, nh, 64)
            + b'\xfe\x80' + b'\x00' * 13 + b'\x01'
            + b'\xfe\x80' + b'\x00' * 13 + b'\x02' + payload)


def hop_by_hop(nh, payload):
    return bytes([nh, 0]) + b'\x00' * 6 + payload


def frag6(nh, payload, offset=0, more=0):
    return struct.pack('!BBHI', nh, 0, (offset << 3) | more, 7) + payload


def auth_hdr(nh, payload):
    return bytes([nh, 1, 0, 0]) + b'\x00' * 8 + payload


def mpls(label, payload, bottom=1):
    return struct.pack('!I', (label << 12) | (bottom << 8) | 64) + payload


DNS_Q = b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00' \
        b'\x07example\x03com\x00\x00\x01\x00\x01'
HTTP_GET = b'GET / HTTP/1.1\r\nHost: example.com\r\n\r\n'


def seed_frames():
    """One frame for every branch of the decode path peek_l4 mirrors."""
    f = {}
    f['udp4 dns'] = eth(0x0800, ip4(17, udp(40000, 53, DNS_Q)))
    f['tcp4 http'] = eth(0x0800, ip4(6, tcp(40001, 80, HTTP_GET)))
    f['tcp4 options'] = eth(0x0800, ip4(6, tcp(40002, 443, b'x' * 10, doff=8,
                                               opts=b'\x01' * 12)))
    f['ip4 options'] = eth(0x0800, ip4(17, udp(5353, 5353, b'abc'), ihl=6,
                                       opts=b'\x01\x01\x01\x00'))
    short = ip4(17, udp(1000, 2000, b'hi'))
    f['udp4 padded'] = eth(0x0800, short + b'\x00' * (46 - len(short)))
    f['vlan udp4'] = vlan(0x0800, ip4(17, udp(123, 123, b'ntp' * 4)))
    f['udp6'] = eth(0x86dd, ip6(17, udp(546, 547, b'dhcp6')))
    f['tcp6'] = eth(0x86dd, ip6(6, tcp(50000, 22, b'ssh')))
    f['ip6 hop-by-hop udp'] = eth(0x86dd, ip6(0, hop_by_hop(17,
                                                            udp(1, 2, b'z'))))
    f['ip6 first fragment tcp'] = eth(0x86dd, ip6(44, frag6(6, tcp(3, 4),
                                                            more=1)))
    f['ip6 later fragment'] = eth(0x86dd, ip6(44, frag6(6, b'\x00' * 24,
                                                        offset=100)))
    f['ip6 auth udp'] = eth(0x86dd, ip6(51, auth_hdr(17, udp(500, 500, b'k'))))
    f['ip6 jumbo-style plen 0'] = eth(0x86dd, ip6(17, udp(9, 10, b'j'),
                                                  plen=0))
    f['mpls udp4'] = eth(0x8847, mpls(16, ip4(17, udp(53, 40000, b'r'))))
    f['mpls 2 labels tcp6'] = eth(0x8847, mpls(16, mpls(17, ip6(6, tcp(1, 2))),
                                                bottom=0))
    f['mpls ethernet tcp4'] = eth(0x8847, mpls(18, eth(0x0800,
                                                       ip4(6, tcp(8080, 9)))))
    f['mpls too deep'] = eth(0x8847, b''.join(
        mpls(20, b'', bottom=0) for _ in range(70))
        + mpls(21, ip4(17, udp(1, 2))))
    f['gre'] = eth(0x0800, ip4(47, b'\x00\x00\x08\x00'
                                   + ip4(17, udp(53, 53, b'g'))))
    f['icmp quote'] = eth(0x0800, ip4(1, b'\x03\x03\x00\x00\x00\x00\x00\x00'
                                         + ip4(6, tcp(1, 2))[:28]))
    f['arp'] = eth(0x0806, b'\x00\x01\x08\x00\x06\x04\x00\x01' + MAC_B
                   + b'\x0a\x00\x00\x01' + b'\x00' * 6 + b'\x0a\x00\x00\x02')
    f['ip4 later fragment'] = eth(0x0800, ip4(17, b'\xaa\xbb\xcc\xdd' * 4,
                                              frag=100))
    f['tcp quote 8 bytes'] = eth(0x0800, ip4(6, tcp(77, 88)[:8]))
    f['udp ulen 4'] = eth(0x0800, ip4(17, udp(1, 2, b'x', ulen=4)))
    f['udp ulen 0'] = eth(0x0800, ip4(17, udp(1, 2, b'x', ulen=0)))
    f['tcp doff 4'] = eth(0x0800, ip4(6, tcp(1, 2, doff=4)))
    f['tcp doff past end'] = eth(0x0800, ip4(6, tcp(1, 2, doff=15)))
    f['ip4 ihl 4'] = eth(0x0800, ip4(17, udp(1, 2), ihl=4))
    f['ip4 total_len < header'] = eth(0x0800, ip4(17, udp(1, 2), total_len=10))
    f['ip4 header only'] = eth(0x0800, ip4(17, b''))
    f['qinq'] = eth(0x88a8, struct.pack('!HH', 5, 0x0800)
                    + ip4(17, udp(1, 2)))
    f['ipv4 ethertype, v6 nibble'] = eth(0x0800, b'\x65'
                                         + ip4(17, udp(3, 4))[1:])
    return f


def expected(data):
    """What Ethernet(data) says: the ports of the UDP or TCP layer that is the
    payload of its first IP/IPv6 layer, else None (including when it raises)."""
    try:
        layer = Ethernet(data)
    except Exception:
        return None
    for _ in range(256):
        name = layer.pkt_name
        if name in ('IP', 'IP6'):
            l4 = layer.payload
            if l4.pkt_name == 'UDP':
                return 17, l4.sport, l4.dport
            if l4.pkt_name == 'TCP':
                return 6, l4.sport, l4.dport
            return None
        if name not in ('Ethernet', 'MPLS'):
            return None
        layer = layer.payload
    return None


class TestPeekL4(unittest.TestCase):

    def assertAgrees(self, data, label):
        self.assertEqual(peek_l4(data), expected(data),
                         '%s: %s' % (label, bytes(data).hex()))

    def test_peek_l4_seed_answers(self):
        """The answers themselves, so agreement cannot hide a shared mistake
        in the frames."""
        f = seed_frames()
        want = {
            'udp4 dns': (17, 40000, 53),
            'tcp4 http': (6, 40001, 80),
            'tcp4 options': (6, 40002, 443),
            'ip4 options': (17, 5353, 5353),
            'udp4 padded': (17, 1000, 2000),
            'vlan udp4': (17, 123, 123),
            'udp6': (17, 546, 547),
            'tcp6': (6, 50000, 22),
            'ip6 hop-by-hop udp': (17, 1, 2),
            'ip6 first fragment tcp': (6, 3, 4),
            'ip6 later fragment': None,
            'ip6 auth udp': (17, 500, 500),
            'ip6 jumbo-style plen 0': (17, 9, 10),
            'mpls udp4': (17, 53, 40000),
            'mpls 2 labels tcp6': (6, 1, 2),
            'mpls ethernet tcp4': (6, 8080, 9),
            'mpls too deep': None,
            'gre': None,
            'icmp quote': None,
            'arp': None,
            'ip4 later fragment': (17, 0xaabb, 0xccdd),
            'tcp quote 8 bytes': (6, 77, 88),
            'udp ulen 4': None,
            'udp ulen 0': (17, 1, 2),
            'tcp doff 4': None,
            'tcp doff past end': None,
            'ip4 ihl 4': None,
            'ip4 total_len < header': None,
            'ip4 header only': None,
            'qinq': None,
            'ipv4 ethertype, v6 nibble': (17, 3, 4),
        }
        self.assertEqual(set(want), set(f))
        for name, frame in f.items():
            self.assertEqual(peek_l4(frame), want[name], name)

    def test_peek_l4_agrees_with_ethernet(self):
        """Every seed frame, and every truncation of it."""
        for name, frame in seed_frames().items():
            for k in range(len(frame) + 1):
                self.assertAgrees(frame[:k], '%s[:%d]' % (name, k))

    def test_peek_l4_agrees_with_ethernet_under_mutation(self):
        """Random byte changes in the headers, which reach the checks the
        seeds do not: odd lengths, offsets and next-header values."""
        rng = random.Random(20261204)
        frames = list(seed_frames().items())
        for i in range(20000):
            name, frame = frames[rng.randrange(len(frames))]
            buf = bytearray(frame)
            for _ in range(rng.randint(1, 3)):
                pos = rng.randrange(min(len(buf), 96))
                buf[pos] = rng.randrange(256)
            cut = len(buf) if rng.random() < 0.7 else rng.randrange(len(buf) + 1)
            self.assertAgrees(bytes(buf[:cut]), '%s mutation %d' % (name, i))

    def test_peek_l4_agrees_with_ethernet_on_a_capture(self):
        cap = os.path.join(os.path.dirname(__file__), 'igmp_v2.pcap')
        n = 0
        for ts, hdr, data in PCAPReader(filename=cap):
            self.assertAgrees(data, 'igmp_v2.pcap frame %d' % (n + 1))
            n += 1
        self.assertGreater(n, 0)

    def test_peek_l4_buffer_types(self):
        frame = seed_frames()['tcp4 http']
        for data in (bytearray(frame), array('B', frame), memoryview(frame),
                     memoryview(bytearray(frame))):
            self.assertEqual(peek_l4(data), (6, 40001, 80), type(data))
        self.assertIsNone(peek_l4(b''))
        self.assertIsNone(peek_l4(bytearray()))
        self.assertRaises(BufferError, peek_l4, memoryview(frame)[::2])
        self.assertRaises(TypeError, peek_l4, 'not bytes')
        self.assertRaises(TypeError, peek_l4, None)


# --------------------------------------------------------- header=False
class TestHeaderFalse(unittest.TestCase):

    def setUp(self):
        self.frames = [(1000, 500000, seed_frames()['udp4 dns']),
                       (1001, 1, seed_frames()['tcp4 http'])]
        fd, self.path = tempfile.mkstemp(suffix='.pcap')
        os.close(fd)
        w = PCAPWriter(filename=self.path, snaplen=65535)
        for sec, usec, data in self.frames:
            w.dump_pkt(data, sec, usec)
        w.close()

    def tearDown(self):
        os.remove(self.path)

    def test_reader_default_still_yields_the_header(self):
        rows = list(PCAPReader(filename=self.path))
        self.assertEqual(len(rows), 2)
        for (ts, hdr, data), (sec, usec, frame) in zip(rows, self.frames):
            self.assertEqual(hdr['ts'], {'tv_sec': sec, 'tv_usec': usec})
            self.assertEqual(hdr['caplen'], len(frame))
            self.assertEqual(data, frame)
        self.assertEqual(rows,
                         list(PCAPReader(filename=self.path, header=True)))

    def test_reader_header_false(self):
        full = list(PCAPReader(filename=self.path))
        bare = list(PCAPReader(filename=self.path, header=False))
        self.assertEqual(len(bare), len(full))
        for (ts, hdr, data), (fts, fhdr, fdata) in zip(bare, full):
            self.assertIsNone(hdr)
            self.assertEqual(ts, fts)
            self.assertEqual(data, fdata)
        self.assertEqual(PCAPReader(filename=self.path, header=False).pkts(),
                         bare)

    def test_header_must_be_a_bool(self):
        for bad in ('no', 0, 1, None, []):
            self.assertRaises(TypeError, PCAPReader, filename=self.path,
                              header=bad)
            # Checked before the device is opened, so this needs no capture
            # privileges and no real device.
            self.assertRaises(TypeError, _pcap.PCAPSocket,
                              devicename='no-such-device', header=bad)

    def test_socket_header_false(self):
        devices = list_devices()
        name = next((d for d in ('lo', 'lo0') if d in devices), None)
        if name is None:
            self.skipTest('no loopback device listed here')
        try:
            sock = _pcap.PCAPSocket(devicename=name, to_ms=20, header=False)
        except Exception:
            self.skipTest('cannot open a live capture here')
        try:
            sock.add_bpf_filter('udp dst port 39918')
            sock.setnonblock(1)
            sender = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
            try:
                for _ in range(3):
                    sender.sendto(b'hdr', ('127.0.0.1', 39918))
            finally:
                sender.close()
            seen = 0
            deadline = time.time() + 2
            while seen < 3 and time.time() < deadline:
                ts, hdr, pkt = next(sock)
                if pkt:
                    self.assertIsNone(hdr)
                    self.assertGreater(ts, 0)
                    seen += 1
                else:
                    time.sleep(0.01)
            self.assertEqual(seen, 3)
        finally:
            sock.close()


if __name__ == '__main__':
    unittest.main()
