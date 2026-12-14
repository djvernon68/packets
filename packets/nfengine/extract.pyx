# cython: language_level=3
# Copyright (c) 2026 Riverbed Technology, Inc.
#
# This software is licensed under the terms and conditions of the MIT License
# accompanying the software ("License").  This software is distributed "AS IS"
# as set forth in the License.

"""Field extraction for the flow meter.

Three front ends fill the same ``nf_pkt``:

``nf_extract_ether``
    An Ethernet frame from an interface capture: up to two VLAN tags
    (802.1Q, 802.1ad and the older 0x9100), an MPLS label stack, then IPv4
    or IPv6. ``vlanId`` is the outermost tag, the one that belongs to the
    interface (IANA: "associated with ingress interface").
``nf_extract_nflog``
    A libpcap ``nflog`` record (LINKTYPE_NFLOG): a 4 byte header and
    netlink TLVs, one of which is the IP packet. Used for the host's own
    traffic, taken at the netfilter OUTPUT hook. There is no link layer, so
    the MAC addresses stay zero; the kernel's input and output interface
    indexes are kept.
``nf_extract_ip``
    A bare IPv4 or IPv6 packet, chosen by its version nibble.

The contract is ``peek_l4``'s (``packets.core.inetpkt``): any byte string
at all is safe to pass, nothing is read outside ``[p, p + caplen)``, and
nothing raises. ``test/test_nfengine_extract.py`` fuzzes all three.

Where the extractor departs from the decoder, it follows the IPFIX
definitions instead, because these values are exported:

- A non-first IPv4 or IPv6 fragment has no transport header, so its ports
  are zero (the decoder reads the fragment's first bytes as one).
- The IPv4 version nibble is checked.
- The octet count is the IP header's own length (total length, or 40 plus
  the IPv6 payload length), so Ethernet padding is not counted. A zero
  length field (a segmentation offload capture, or an IPv6 jumbogram)
  falls back to the frame's length on the wire from the IP header on.
"""

from libc.stdint cimport uint8_t, uint16_t, uint32_t
from libc.string cimport memcpy, memset

# EtherTypes.
cdef enum:
    _ET_IPV4 = 0x0800
    _ET_IPV6 = 0x86DD
    _ET_8021Q = 0x8100
    _ET_8021AD = 0x88A8
    _ET_QINQ_OLD = 0x9100
    _ET_MPLS_UC = 0x8847
    _ET_MPLS_MC = 0x8848

# IP protocol numbers.
cdef enum:
    _P_ICMP = 1
    _P_TCP = 6
    _P_UDP = 17
    _P_DCCP = 33
    _P_ICMP6 = 58
    _P_SCTP = 132
    _P_UDPLITE = 136

# How many VLAN tags and MPLS labels are followed before the frame is given
# up as not IP. Two tags is 802.1ad (QinQ); 64 labels is the decoder's
# MPLS_MAX_STACK_DEPTH.
cdef enum:
    _MAX_TAGS = 2
    _MAX_LABELS = 64

# NFLOG TLV types (linux/netfilter/nfnetlink_log.h).
cdef enum:
    _NFULA_IFINDEX_INDEV = 4
    _NFULA_IFINDEX_OUTDEV = 5
    _NFULA_PAYLOAD = 9

# libpcap link types the offline reader accepts (pcap_datalink() values).
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 12           # DLT_RAW on Linux
LINKTYPE_RAW_IANA = 101     # LINKTYPE_RAW as written in pcap files
LINKTYPE_NFLOG = 239
LINKTYPE_IPV4 = 228
LINKTYPE_IPV6 = 229

NOT_IP = NF_NOT_IP
IPV4 = NF_IPV4
IPV6 = NF_IPV6
MALFORMED = NF_MALFORMED
TRUNCATED = NF_TRUNCATED
ST_NO_TRANSPORT = NF_ST_NO_TRANSPORT
ST_FRAGMENT = NF_ST_FRAGMENT


cdef inline uint16_t _rd16(const uint8_t *p) noexcept nogil:
    return (<uint16_t>p[0] << 8) | p[1]


cdef inline int _short(uint32_t have, uint32_t need,
                       uint32_t wire) noexcept nogil:
    """A header that is not all there: cut short by the snap length when the
    packet on the wire was long enough to hold it, malformed otherwise."""
    if wire > have and wire >= need:
        return NF_TRUNCATED
    return NF_MALFORMED


cdef inline bint _is_ip6_ext(uint8_t nh) noexcept nogil:
    """The IPv6 extension headers walked to reach the upper layer (RFC 7045
    section 4 lists them): Hop-by-Hop (0), Routing (43), Fragment (44),
    AH (51), Destination Options (60), Mobility (135), HIP (139) and
    Shim6 (140). ESP (50) is not walked: what follows it is encrypted, so
    ESP is the upper layer."""
    return (nh == 0 or nh == 43 or nh == 44 or nh == 51 or nh == 60 or
            nh == 135 or nh == 139 or nh == 140)


cdef void _transport(const uint8_t *p, Py_ssize_t n, uint8_t proto,
                     uint8_t version, nf_pkt *out) noexcept nogil:
    """The transport header, from ``n`` bytes at ``p``. ``n`` may be zero or
    negative when the IP header used up the packet."""
    if proto == _P_TCP:
        if n < 20 or (p[12] >> 4) < 5:
            out.status |= NF_ST_NO_TRANSPORT
            return
        memcpy(out.sourceTransportPort, p, 2)
        memcpy(out.destinationTransportPort, p + 2, 2)
        memcpy(out.tcpSourcePort, p, 2)
        memcpy(out.tcpDestinationPort, p + 2, 2)
        memcpy(out.tcpSequenceNumber, p + 4, 4)
        memcpy(out.tcpAcknowledgementNumber, p + 8, 4)
        # IANA 6: the data offset nibble is reported as zero.
        out.tcpControlBits[0] = p[12] & 0x0F
        out.tcpControlBits[1] = p[13]
        memcpy(out.tcpWindowSize, p + 14, 2)
        memcpy(out.tcpUrgentPointer, p + 18, 2)
        out.tcpHeaderLength = (p[12] >> 4) * 4
        out.tcp_end = (p[13] & 0x05) != 0          # FIN (0x01), RST (0x04)
    elif proto == _P_UDP or proto == _P_UDPLITE:
        if n < 8:
            out.status |= NF_ST_NO_TRANSPORT
            return
        memcpy(out.sourceTransportPort, p, 2)
        memcpy(out.destinationTransportPort, p + 2, 2)
        if proto == _P_UDP:
            memcpy(out.udpSourcePort, p, 2)
            memcpy(out.udpDestinationPort, p + 2, 2)
    elif proto == _P_SCTP or proto == _P_DCCP:
        # IANA 7 and 11 name both; their ports are the first four bytes.
        if n < 4:
            out.status |= NF_ST_NO_TRANSPORT
            return
        memcpy(out.sourceTransportPort, p, 2)
        memcpy(out.destinationTransportPort, p + 2, 2)
    elif proto == _P_ICMP and version == 4:
        if n < 2:
            out.status |= NF_ST_NO_TRANSPORT
            return
        out.icmpTypeIPv4 = p[0]
        out.icmpCodeIPv4 = p[1]
        memcpy(out.icmpTypeCodeIPv4, p, 2)          # type * 256 + code
    elif proto == _P_ICMP6 and version == 6:
        if n < 2:
            out.status |= NF_ST_NO_TRANSPORT
            return
        out.icmpTypeIPv6 = p[0]
        out.icmpCodeIPv6 = p[1]
        memcpy(out.icmpTypeCodeIPv6, p, 2)


cdef int _ip4(const uint8_t *p, uint32_t n, uint32_t wire,
              nf_pkt *out) noexcept nogil:
    cdef:
        uint32_t ihl, total, end
    if n < 20:
        return _short(n, 20, wire)
    if (p[0] >> 4) != 4:
        return NF_MALFORMED
    ihl = (p[0] & 0x0F) * 4
    if ihl < 20:
        return NF_MALFORMED
    if n < ihl:
        return _short(n, ihl, wire)
    total = _rd16(p + 2)
    if total == 0:
        if wire < ihl:
            return NF_MALFORMED
        out.octets = wire
        end = n
    else:
        if total < ihl:
            return NF_MALFORMED
        out.octets = total
        # Bytes past the stated length are a trailer, not this packet.
        end = total if total < n else n
    out.ipVersion = 4
    out.ipClassOfService = p[1]
    out.ipDiffServCodePoint = p[1] >> 2
    out.ipPrecedence = p[1] >> 5
    memcpy(out.totalLengthIPv4, p + 2, 2)
    # IANA 197: bits 0-2 (most significant first) are RS, DF and MF, as in
    # the IPv4 header; bits 3-7 are "don't care" and are sent as zero.
    out.fragmentFlags = p[6] & 0xE0
    out.ipTTL = p[8]
    out.protocolIdentifier = p[9]
    memcpy(out.sourceIPv4Address, p + 12, 4)
    memcpy(out.destinationIPv4Address, p + 16, 4)
    out.ipHeaderLength = <uint8_t>ihl
    if _rd16(p + 6) & 0x1FFF:
        out.status |= NF_ST_FRAGMENT
        return NF_IPV4
    _transport(p + ihl, <Py_ssize_t>end - <Py_ssize_t>ihl, p[9], 4, out)
    return NF_IPV4


cdef int _ip6(const uint8_t *p, uint32_t n, uint32_t wire,
              nf_pkt *out) noexcept nogil:
    cdef:
        uint32_t plen, end, off, size
        uint8_t cur, tc
    if n < 40:
        return _short(n, 40, wire)
    if (p[0] >> 4) != 6:
        return NF_MALFORMED
    plen = _rd16(p + 4)
    if plen == 0:
        if wire < 40:
            return NF_MALFORMED
        out.octets = wire
        end = n
    else:
        out.octets = 40 + plen
        end = 40 + plen if 40 + plen < n else n
    tc = ((p[0] & 0x0F) << 4) | (p[1] >> 4)
    out.ipVersion = 6
    out.ipClassOfService = tc
    out.ipDiffServCodePoint = tc >> 2
    out.ipPrecedence = tc >> 5
    out.flowLabelIPv6[1] = p[1] & 0x0F
    out.flowLabelIPv6[2] = p[2]
    out.flowLabelIPv6[3] = p[3]
    memcpy(out.payloadLengthIPv6, p + 4, 2)
    out.nextHeaderIPv6 = p[6]
    out.ipTTL = p[7]
    memcpy(out.sourceIPv6Address, p + 8, 16)
    memcpy(out.destinationIPv6Address, p + 24, 16)
    out.ipHeaderLength = 40         # IANA 189: "For IPv6, ... 40"
    off = 40
    cur = p[6]
    # Each step moves at least 8 bytes forward and stops at end, which is
    # at most n, so the walk ends.
    while _is_ip6_ext(cur):
        if cur == 44:
            if off + 8 > end:
                break
            if p[off + 3] & 1:
                out.fragmentFlags |= 0x20           # IANA 197 bit 2: M
            if _rd16(p + off + 2) >> 3:
                out.protocolIdentifier = p[off]
                out.status |= NF_ST_FRAGMENT
                return NF_IPV6
            cur = p[off]
            off += 8
            continue
        if off + 2 > end:
            break
        if cur == 51:
            size = (<uint32_t>p[off + 1] + 2) * 4
        else:
            size = (<uint32_t>p[off + 1] + 1) * 8
        if off + size > end:
            break
        cur = p[off]
        off += size
    out.protocolIdentifier = cur
    if _is_ip6_ext(cur):
        # The chain runs past the bytes there are: the upper layer is not
        # known, and the header the walk stopped at stands in for it.
        out.status |= NF_ST_NO_TRANSPORT
        return NF_IPV6
    _transport(p + off, <Py_ssize_t>end - <Py_ssize_t>off, cur, 6, out)
    return NF_IPV6


cdef inline int _ip(const uint8_t *p, uint32_t n, uint32_t wire,
                    nf_pkt *out) noexcept nogil:
    if n < 1:
        return NF_NOT_IP
    if (p[0] >> 4) == 4:
        return _ip4(p, n, wire, out)
    if (p[0] >> 4) == 6:
        return _ip6(p, n, wire, out)
    return NF_NOT_IP


cdef int nf_extract_ip(const uint8_t *p, uint32_t caplen,
                       uint32_t wirelen, nf_pkt *out) noexcept nogil:
    memset(out, 0, sizeof(nf_pkt))
    return _ip(p, caplen, wirelen, out)


cdef int nf_extract_ether(const uint8_t *p, uint32_t caplen,
                          uint32_t wirelen, nf_pkt *out) noexcept nogil:
    cdef:
        uint32_t off = 14
        uint32_t wire
        uint16_t etype
        int tags = 0
        int labels = 0
    memset(out, 0, sizeof(nf_pkt))
    if caplen < 14:
        return NF_NOT_IP
    memcpy(out.destinationMacAddress, p, 6)
    memcpy(out.sourceMacAddress, p + 6, 6)
    etype = _rd16(p + 12)
    while (etype == _ET_8021Q or etype == _ET_8021AD or
           etype == _ET_QINQ_OLD):
        if tags == _MAX_TAGS or off + 4 > caplen:
            return NF_NOT_IP
        if tags == 0:
            out.vlanId[0] = p[off] & 0x0F
            out.vlanId[1] = p[off + 1]
        etype = _rd16(p + off + 2)
        off += 4
        tags += 1
    if etype == _ET_MPLS_UC or etype == _ET_MPLS_MC:
        while True:
            if labels == _MAX_LABELS or off + 4 > caplen:
                return NF_NOT_IP
            off += 4
            labels += 1
            if p[off - 2] & 1:                      # bottom of stack
                break
        if off >= caplen:
            return NF_NOT_IP
        # No EtherType after a label stack: the first nibble tells IPv4 and
        # IPv6 apart. Anything else (a pseudowire's Ethernet frame, most
        # often) is not metered.
        etype = (_ET_IPV4 if (p[off] >> 4) == 4 else
                 _ET_IPV6 if (p[off] >> 4) == 6 else 0)
    wire = wirelen - off if wirelen > off else 0
    if etype == _ET_IPV4:
        return _ip4(p + off, caplen - off, wire, out)
    if etype == _ET_IPV6:
        return _ip6(p + off, caplen - off, wire, out)
    return NF_NOT_IP


cdef int nf_extract_nflog(const uint8_t *p, uint32_t caplen,
                          uint32_t wirelen, nf_pkt *out) noexcept nogil:
    """LINKTYPE_NFLOG (https://www.tcpdump.org/linktypes/LINKTYPE_NFLOG.html):
    family, version (0) and resource ID, then TLVs. Each TLV's length and
    type are in the reading host's byte order (libpcap swaps them when a
    file comes from the other byte order); the length includes the 4 byte
    TLV header, and TLVs are padded to 4 bytes. Interface indexes are
    netlink attributes and so big-endian."""
    cdef:
        uint32_t off = 4
        uint32_t tlen, ttype, have
        const uint8_t *payload = NULL
        uint32_t plen = 0
        uint32_t pwire = 0
        uint16_t word
    memset(out, 0, sizeof(nf_pkt))
    if caplen < 4 or p[1] != 0:
        return NF_NOT_IP
    while off + 4 <= caplen:
        memcpy(&word, p + off, 2)
        tlen = word
        memcpy(&word, p + off + 2, 2)
        ttype = word & 0x3FFF       # NLA_TYPE_MASK: drop the nested and
                                    # byte-order flags
        if tlen < 4:
            break
        have = caplen - off
        if ttype == _NFULA_PAYLOAD:
            payload = p + off + 4
            pwire = tlen - 4
            plen = pwire if tlen <= have else have - 4
        elif tlen >= 8 and tlen <= have:
            if ttype == _NFULA_IFINDEX_INDEV:
                out.in_ifindex = ((<uint32_t>_rd16(p + off + 4) << 16) |
                                  _rd16(p + off + 6))
            elif ttype == _NFULA_IFINDEX_OUTDEV:
                out.out_ifindex = ((<uint32_t>_rd16(p + off + 4) << 16) |
                                   _rd16(p + off + 6))
        if tlen > have:
            break
        off += (tlen + 3) & ~(<uint32_t>3)
    if payload == NULL:
        return NF_NOT_IP
    out.local_origin = 1
    return _ip(payload, plen, pwire, out)


# ------------------------------------------------------------- Python side

cdef nf_pkt _layout


cdef dict _field_offsets():
    cdef size_t base = <size_t>&_layout
    cdef dict table = {
        4: (<size_t>&_layout.protocolIdentifier, 1),
        5: (<size_t>&_layout.ipClassOfService, 1),
        6: (<size_t>&_layout.tcpControlBits[0], 2),
        7: (<size_t>&_layout.sourceTransportPort[0], 2),
        8: (<size_t>&_layout.sourceIPv4Address[0], 4),
        11: (<size_t>&_layout.destinationTransportPort[0], 2),
        12: (<size_t>&_layout.destinationIPv4Address[0], 4),
        27: (<size_t>&_layout.sourceIPv6Address[0], 16),
        28: (<size_t>&_layout.destinationIPv6Address[0], 16),
        31: (<size_t>&_layout.flowLabelIPv6[0], 4),
        32: (<size_t>&_layout.icmpTypeCodeIPv4[0], 2),
        56: (<size_t>&_layout.sourceMacAddress[0], 6),
        58: (<size_t>&_layout.vlanId[0], 2),
        60: (<size_t>&_layout.ipVersion, 1),
        80: (<size_t>&_layout.destinationMacAddress[0], 6),
        139: (<size_t>&_layout.icmpTypeCodeIPv6[0], 2),
        176: (<size_t>&_layout.icmpTypeIPv4, 1),
        177: (<size_t>&_layout.icmpCodeIPv4, 1),
        178: (<size_t>&_layout.icmpTypeIPv6, 1),
        179: (<size_t>&_layout.icmpCodeIPv6, 1),
        180: (<size_t>&_layout.udpSourcePort[0], 2),
        181: (<size_t>&_layout.udpDestinationPort[0], 2),
        182: (<size_t>&_layout.tcpSourcePort[0], 2),
        183: (<size_t>&_layout.tcpDestinationPort[0], 2),
        184: (<size_t>&_layout.tcpSequenceNumber[0], 4),
        185: (<size_t>&_layout.tcpAcknowledgementNumber[0], 4),
        186: (<size_t>&_layout.tcpWindowSize[0], 2),
        187: (<size_t>&_layout.tcpUrgentPointer[0], 2),
        188: (<size_t>&_layout.tcpHeaderLength, 1),
        189: (<size_t>&_layout.ipHeaderLength, 1),
        190: (<size_t>&_layout.totalLengthIPv4[0], 2),
        191: (<size_t>&_layout.payloadLengthIPv6[0], 2),
        192: (<size_t>&_layout.ipTTL, 1),
        193: (<size_t>&_layout.nextHeaderIPv6, 1),
        195: (<size_t>&_layout.ipDiffServCodePoint, 1),
        196: (<size_t>&_layout.ipPrecedence, 1),
        197: (<size_t>&_layout.fragmentFlags, 1),
    }
    return {element_id: (address - base, width)
            for element_id, (address, width) in table.items()}


#: element ID -> (offset in nf_pkt, width): where each per-packet element
#: is, in network byte order at its IANA default length. The flow cache
#: compiles a record's key and first-packet fields from this.
PACKET_FIELDS = _field_offsets()

#: sizeof(nf_pkt), for the tests.
PACKET_SIZE = sizeof(nf_pkt)


def extract(data, int linktype=LINKTYPE_ETHERNET, wirelen=None):
    """Run one front end over ``data`` and return ``(result, values)``.

    For tests and for looking at what the meter sees; the meter itself
    never comes through here. ``result`` is ``IPV4``, ``IPV6``, ``NOT_IP``,
    ``MALFORMED`` or ``TRUNCATED``. ``values`` maps each element ID in
    ``PACKET_FIELDS`` to its raw big-endian bytes, plus ``'octets'``,
    ``'in_ifindex'``, ``'out_ifindex'``, ``'tcp_end'``, ``'status'`` and
    ``'local_origin'``.
    ``wirelen`` is the packet's length on the wire, ``len(data)`` by
    default.
    """
    cdef:
        const uint8_t[::1] mv
        const uint8_t *ptr = NULL
        uint32_t n
        uint32_t wire
        nf_pkt pkt
        int result
        char *raw
    if data is None:
        raise TypeError('extract needs a packet, not None')
    mv = bytes(data) if not isinstance(data, bytes) else data
    n = mv.shape[0]
    wire = n if wirelen is None else wirelen
    if n:
        ptr = &mv[0]
    else:
        ptr = <const uint8_t *>b''
    if linktype == LINKTYPE_ETHERNET:
        result = nf_extract_ether(ptr, n, wire, &pkt)
    elif linktype == LINKTYPE_NFLOG:
        result = nf_extract_nflog(ptr, n, wire, &pkt)
    elif linktype in (LINKTYPE_RAW, LINKTYPE_RAW_IANA, LINKTYPE_IPV4,
                      LINKTYPE_IPV6):
        result = nf_extract_ip(ptr, n, wire, &pkt)
    else:
        raise ValueError('link type %d is not supported' % linktype)
    raw = <char *>&pkt
    values = {element_id: raw[offset:offset + width]
              for element_id, (offset, width) in PACKET_FIELDS.items()}
    values['octets'] = pkt.octets
    values['in_ifindex'] = pkt.in_ifindex
    values['out_ifindex'] = pkt.out_ifindex
    values['tcp_end'] = pkt.tcp_end
    values['status'] = pkt.status
    values['local_origin'] = pkt.local_origin
    return result, values
