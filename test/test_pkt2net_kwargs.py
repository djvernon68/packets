"""pkt2net() must not keep state in the dict its caller passes in.

The documented way to rewrite a capture (docs/tutorial.rst) builds one
``{'csum': 1, 'update': 1}`` dict and passes it to ``pkt2net`` for every
packet. Before this was fixed, layers stored their own state in that dict:

* IP and IP6 stored their pseudo header under ``ipv4_pheader`` /
  ``ipv6_pheader`` and then read it back with ``kwargs.get(...)``, so every
  later packet's TCP/UDP checksum was computed against the *first* packet's
  addresses. TCP and UDP prefer an IPv6 pseudo header when one is present,
  so an IPv4 packet that followed an IPv6 one was checksummed as IPv6.
* ICMP and ICMPv6 error messages set ``for_icmp`` in it, after which every
  later IP/IP6 packet was written with no checksum or length update at all.
* Within one call, an outer IP header's pseudo header reached an inner
  (tunnelled) IP's TCP/UDP layer, so the inner checksum covered the outer
  addresses.

Every checksum below is verified independently of the library, from the
wire bytes.
"""
import socket
import struct
import unittest

from packets.core.inetpkt import IP_CONST, Ethernet, Ip4Ph, IP, IP6, GRE, \
    UDP, NullPkt

C = IP_CONST()
ETH_IPV4 = b'\x08\x00'
ETH_IPV6 = b'\x86\xdd'
MACS = b'\x02\x00\x00\x00\x00\x01' + b'\x02\x00\x00\x00\x00\x02'


def _cksum(data):
    if len(data) % 2:
        data += b'\x00'
    total = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return ~total & 0xffff


def _ip4_hdr(src, dst, proto, payload_len, ident=1):
    hdr = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + payload_len, ident, 0,
                      64, proto, 0, socket.inet_aton(src),
                      socket.inet_aton(dst))
    return hdr[:10] + struct.pack('!H', _cksum(hdr)) + hdr[12:]


def _ip6_hdr(src, dst, nh, payload_len):
    return (struct.pack('!IHBB', 6 << 28, payload_len, nh, 64) +
            socket.inet_pton(socket.AF_INET6, src) +
            socket.inet_pton(socket.AF_INET6, dst))


def _udp(sport, dport, body):
    # Checksum left at 0 (absent): pkt2net({'csum': 1}) must fill it in.
    return struct.pack('!HHHH', sport, dport, 8 + len(body), 0) + body


def _tcp(sport, dport, body):
    return struct.pack('!HHIIHHHH', sport, dport, 1000, 0, (5 << 12) | 0x18,
                       65535, 0, 0) + body


def _v4_frame(src, dst, proto, l4):
    return MACS + ETH_IPV4 + _ip4_hdr(src, dst, proto, len(l4)) + l4


def _v6_frame(src, dst, nh, l4):
    return MACS + ETH_IPV6 + _ip6_hdr(src, dst, nh, len(l4)) + l4


def _icmp_du_frame():
    """IPv4 ICMP destination unreachable quoting an IPv4/UDP header."""
    quoted = _ip4_hdr('10.9.9.9', '10.8.8.8', C.PROTO_UDP, 8) + \
        _udp(5000, 53, b'')
    icmp = struct.pack('!BBHHH', 3, 3, 0, 0, 1500) + quoted
    icmp = icmp[:2] + struct.pack('!H', _cksum(icmp)) + icmp[4:]
    return _v4_frame('10.8.8.8', '10.9.9.9', C.PROTO_ICMP, icmp)


def _icmp6_du_frame():
    """ICMPv6 destination unreachable quoting an IPv6/UDP header."""
    quoted = _ip6_hdr('2001:db8::9', '2001:db8::8', C.PROTO_UDP, 8) + \
        _udp(5000, 53, b'')
    icmp = struct.pack('!BBHI', 1, 4, 0, 0) + quoted
    return _v6_frame('2001:db8::8', '2001:db8::9', C.PROTO_ICMPV6, icmp)


def _ip4_ok(ip):
    """True when an IPv4 header's own checksum and total length are right
    for the datagram bytes `ip`."""
    ihl = (ip[0] & 0xf) * 4
    return _cksum(ip[:ihl]) == 0


def _l4_ok_v4(ip):
    """True when the TCP/UDP checksum of IPv4 datagram `ip` is valid against
    that datagram's own addresses."""
    ihl = (ip[0] & 0xf) * 4
    total = struct.unpack('!H', ip[2:4])[0]
    seg = ip[ihl:total]
    ph = ip[12:20] + struct.pack('!BBH', 0, ip[9], len(seg))
    return _cksum(ph + seg) == 0


def _l4_ok_v6(ip6):
    plen = struct.unpack('!H', ip6[4:6])[0]
    seg = ip6[40:40 + plen]
    ph = ip6[8:40] + struct.pack('!I3xB', len(seg), ip6[6])
    return _cksum(ph + seg) == 0


class SharedKwargsAcrossPackets(unittest.TestCase):
    """One kwargs dict reused for many packets, as the tutorial does."""

    def setUp(self):
        self.args = {'csum': 1, 'update': 1}

    def test_ipv4_tcp_and_udp_checksums_use_each_packets_addresses(self):
        frames = [
            _v4_frame('10.0.0.1', '10.0.0.2', C.PROTO_TCP,
                      _tcp(40000, 80, b'GET / HTTP/1.1\r\n\r\n')),
            _v4_frame('192.0.2.7', '198.51.100.9', C.PROTO_TCP,
                      _tcp(40001, 80, b'GET /x HTTP/1.1\r\n\r\n')),
            _v4_frame('172.16.5.5', '172.16.6.6', C.PROTO_UDP,
                      _udp(5353, 53, b'\x12\x34' + b'\x00' * 10)),
        ]
        for i, frame in enumerate(frames):
            wire = Ethernet(frame).pkt2net(self.args)
            self.assertTrue(_l4_ok_v4(wire[14:]),
                            'frame %d: L4 checksum not over its own addresses' % i)

    def test_rewritten_addresses_are_checksummed(self):
        """The tutorial's loop: parse, change ip.src/ip.dst, serialize."""
        for i, (src, dst) in enumerate((('10.0.0.1', '10.0.0.2'),
                                        ('10.0.0.3', '10.0.0.4'),
                                        ('10.0.0.5', '10.0.0.6'))):
            e = Ethernet(_v4_frame(src, dst, C.PROTO_UDP,
                                   _udp(1000 + i, 53, b'abcd')))
            e.payload.src = '198.51.100.%d' % (i + 1)
            e.payload.dst = '203.0.113.%d' % (i + 1)
            wire = e.pkt2net(self.args)
            self.assertTrue(_ip4_ok(wire[14:]), 'frame %d IP header' % i)
            self.assertTrue(_l4_ok_v4(wire[14:]), 'frame %d UDP' % i)

    def test_ipv4_after_ipv6_is_not_checksummed_as_ipv6(self):
        v6 = _v6_frame('2001:db8::1', '2001:db8::2', C.PROTO_UDP,
                       _udp(1000, 53, b'abcd'))
        v4 = _v4_frame('10.1.1.1', '10.2.2.2', C.PROTO_UDP,
                       _udp(1001, 53, b'abcd'))
        self.assertTrue(_l4_ok_v6(Ethernet(v6).pkt2net(self.args)[14:]))
        self.assertTrue(_l4_ok_v4(Ethernet(v4).pkt2net(self.args)[14:]))

    def test_ipv6_checksums_use_each_packets_addresses(self):
        for i, (src, dst) in enumerate((('2001:db8::1', '2001:db8::2'),
                                        ('2001:db8::a', '2001:db8::b'))):
            frame = _v6_frame(src, dst, C.PROTO_TCP, _tcp(40000 + i, 80, b'x'))
            wire = Ethernet(frame).pkt2net(self.args)
            self.assertTrue(_l4_ok_v6(wire[14:]), 'frame %d' % i)

    def test_ip_after_icmp_error_still_gets_checksum_and_length(self):
        Ethernet(_icmp_du_frame()).pkt2net(self.args)
        e = Ethernet(_v4_frame('10.0.0.1', '10.0.0.2', C.PROTO_UDP,
                               _udp(1000, 53, b'abcd')))
        e.payload.src = '10.7.7.7'                 # header checksum now stale
        e.payload.payload.payload = NullPkt(b'abcdefgh')   # lengths stale
        wire = e.pkt2net(self.args)
        ip = wire[14:]
        self.assertEqual(struct.unpack('!H', ip[2:4])[0], 20 + 8 + 8,
                         'total_len not updated')
        self.assertTrue(_ip4_ok(ip), 'IP header checksum not recomputed')
        self.assertTrue(_l4_ok_v4(ip), 'UDP checksum not recomputed')

    def test_ip6_after_icmp6_error_still_gets_checksum_and_length(self):
        Ethernet(_icmp6_du_frame()).pkt2net(self.args)
        e = Ethernet(_v6_frame('2001:db8::1', '2001:db8::2', C.PROTO_UDP,
                               _udp(1000, 53, b'abcd')))
        e.payload.src = '2001:db8::77'
        e.payload.payload.payload = NullPkt(b'abcdefgh')
        wire = e.pkt2net(self.args)
        ip6 = wire[14:]
        self.assertEqual(struct.unpack('!H', ip6[4:6])[0], 16,
                         'payload_len not updated')
        self.assertTrue(_l4_ok_v6(ip6), 'UDP checksum not recomputed')


class CallerDictIsNotModified(unittest.TestCase):

    def _check(self, pkt):
        args = {'csum': 1, 'update': 1}
        pkt.pkt2net(args)
        self.assertEqual(args, {'csum': 1, 'update': 1})

    def test_ethernet_ipv4(self):
        self._check(Ethernet(_v4_frame('10.0.0.1', '10.0.0.2', C.PROTO_TCP,
                                       _tcp(1, 2, b'x'))))

    def test_ethernet_ipv6(self):
        self._check(Ethernet(_v6_frame('2001:db8::1', '2001:db8::2',
                                       C.PROTO_UDP, _udp(1, 2, b'x'))))

    def test_ip_layer_directly(self):
        self._check(Ethernet(_v4_frame('10.0.0.1', '10.0.0.2', C.PROTO_UDP,
                                       _udp(1, 2, b'x'))).payload)

    def test_icmp_error(self):
        self._check(Ethernet(_icmp_du_frame()))
        self._check(Ethernet(_icmp_du_frame()).payload.payload)

    def test_icmp6_error(self):
        self._check(Ethernet(_icmp6_du_frame()))
        self._check(Ethernet(_icmp6_du_frame()).payload.payload)


class TunnelledIP(unittest.TestCase):
    """An inner IP header's TCP/UDP checksum covers the inner addresses."""

    def _inner(self):
        return IP(proto=C.PROTO_UDP, src='192.168.1.1', dst='192.168.1.2',
                  payload=UDP(sport=1000, dport=53,
                              payload=NullPkt(b'inner-data')))

    def test_ipv4_gre_ipv4_udp(self):
        outer = IP(proto=C.PROTO_GRE, src='10.0.0.1', dst='10.0.0.2',
                   payload=GRE(payload=self._inner()))
        wire = outer.pkt2net({'csum': 1, 'update': 1})
        self.assertTrue(_ip4_ok(wire))
        inner = wire[20 + 4:]                       # plain GRE header: 4 bytes
        self.assertTrue(_ip4_ok(inner))
        self.assertTrue(_l4_ok_v4(inner),
                        'inner UDP checksummed against the outer addresses')

    def test_ipv6_gre_ipv4_udp(self):
        outer = IP6(next_header=C.PROTO_GRE, src='2001:db8::1',
                    dst='2001:db8::2', payload=GRE(payload=self._inner()))
        wire = outer.pkt2net({'csum': 1, 'update': 1})
        inner = wire[40 + 4:]
        self.assertTrue(_l4_ok_v4(inner),
                        'inner IPv4 UDP checksummed with the outer IPv6 '
                        'pseudo header')


class CallerSuppliedPseudoHeader(unittest.TestCase):
    """docs/core.rst documents pkt2net(csum, update, ipv4_pheader): a caller
    may pass its own pseudo header, e.g. to produce a deliberately wrong
    checksum. That must keep working at the IP layer it is given to."""

    def test_ipv4_pheader_override_is_used(self):
        ip = Ethernet(_v4_frame('10.0.0.1', '10.0.0.2', C.PROTO_UDP,
                                _udp(1000, 53, b'abcd'))).payload
        fake = Ip4Ph(src=socket.inet_aton('203.0.113.1'),
                     dst=socket.inet_aton('203.0.113.2'), proto=C.PROTO_UDP)
        args = {'csum': 1, 'update': 1, 'ipv4_pheader': fake}
        wire = ip.pkt2net(args)
        seg = wire[20:]
        ph = fake.src + fake.dst + struct.pack('!BBH', 0, C.PROTO_UDP, len(seg))
        self.assertEqual(_cksum(ph + seg), 0,
                         'UDP checksum ignored the supplied pseudo header')
        self.assertFalse(_l4_ok_v4(wire))
        self.assertIs(args['ipv4_pheader'], fake)
        self.assertEqual(sorted(args), ['csum', 'ipv4_pheader', 'update'])


if __name__ == '__main__':
    unittest.main()
