# cython: language_level=3

# Copyright (c) 2019-2026 Riverbed Technology, Inc.
#
# This software is licensed under the terms and conditions of the MIT License
# accompanying the software ("License").  This software is distributed "AS IS"
# as set forth in the License.

from cpython.array cimport array
from cpython.bytes cimport PyBytes_FromStringAndSize, PyBytes_AS_STRING, \
                           PyBytes_GET_SIZE
from cpython.unicode cimport PyUnicode_DecodeASCII
from libc.stdint cimport uint32_t, uint16_t
from libc.string cimport memcpy, memset
cimport cython


# --- Shared parse-buffer readers --------------------------------------------
# Defined here rather than in inetpkt.pyx so protos/dns.pyx gets the same
# inlined code instead of a second copy of it. Every parser in the package
# reads its header fields through these.

cdef extern from *:
    """
    /* C-1: a checked build of rd_u16/rd_u32, for the fuzz tests. Off unless
     * the build is given -DPACKETS_RD_CHECK=1 (CFLAGS), and then a read past
     * the end of its buffer stops the process with the offset, rather than
     * reading whatever memory follows. Off, the test below is a constant 0
     * and the compiler removes it: production readers stay unchecked.
     */
    #ifndef PACKETS_RD_CHECK
    #define PACKETS_RD_CHECK 0
    #endif
    #include <stdio.h>
    #include <stdlib.h>
    static CYTHON_INLINE void packets_rd_oob(Py_ssize_t off, int width,
                                             Py_ssize_t size) {
        fprintf(stderr, "packets: rd_u%d at offset %ld of a %ld-byte "
                "buffer\\n", width * 8, (long)off, (long)size);
        fflush(stderr);
        abort();
    }
    /* C-2: the BGP primitives' precondition (inetpkt.pyx design note 5),
     * checked the same way: a caller's end past its buffer stops the process.
     */
    static CYTHON_INLINE void packets_end_oob(Py_ssize_t end,
                                              Py_ssize_t size) {
        fprintf(stderr, "packets: end %ld past a %ld-byte buffer\\n",
                (long)end, (long)size);
        fflush(stderr);
        abort();
    }
    """
    # The macro, as a C int: 1 in a checked build, 0 otherwise.
    int PACKETS_RD_CHECK
    void packets_rd_oob(Py_ssize_t off, int width, Py_ssize_t size) nogil
    void packets_end_oob(Py_ssize_t end, Py_ssize_t size) nogil

cdef inline uint16_t rd_u16(const unsigned char[:] b, Py_ssize_t off) nogil:
    """Read a big-endian (network order) 16-bit word from a typed memoryview.

    Direct-indexing replacement for ``unpack('!H', buf[off:off+2])[0]`` that
    avoids allocating a buffer slice and an unpack tuple per field.

    ``nogil`` because the routing decode primitives in inetpkt.pyx are
    ``nogil`` and a ``nogil`` function may only call ``nogil`` functions. This
    is pure arithmetic over a typed memoryview -- no Python object is touched
    -- so the declaration costs nothing and changes no caller: holding the GIL
    while calling a ``nogil`` function is always legal.

    The directives are a ``with`` block rather than the ``@cython.*``
    decorators they used to be. A decorator on a ``cdef inline`` **in a .pxd**
    is parsed and then silently dropped, on both Cython 0.28.1 and 0.29.x, so
    this reader had been compiling with full bounds and wraparound checks, a
    RefNanny context and a WriteUnraisable error path -- the exact opposite of
    what it claimed, and of what need_bytes below documents. A ``with`` block
    is honoured. Callers guard with need_bytes or _have_range before reading,
    which is what makes the unchecked index safe.
    """
    with cython.boundscheck(False), cython.wraparound(False):
        if PACKETS_RD_CHECK and (off < 0 or off + 2 > b.shape[0]):
            packets_rd_oob(off, 2, b.shape[0])
        return (<uint16_t>b[off] << 8) | b[off + 1]


cdef inline uint32_t rd_u32(const unsigned char[:] b, Py_ssize_t off) nogil:
    """Read a big-endian (network order) 32-bit word from a typed memoryview.

    Direct-indexing replacement for ``unpack('!I', buf[off:off+4])[0]``.

    ``nogil`` and ``with``-block directives for the same reasons as rd_u16.
    """
    with cython.boundscheck(False), cython.wraparound(False):
        if PACKETS_RD_CHECK and (off < 0 or off + 4 > b.shape[0]):
            packets_rd_oob(off, 4, b.shape[0])
        return ((<uint32_t>b[off] << 24) | (<uint32_t>b[off + 1] << 16) |
                (<uint32_t>b[off + 2] << 8) | b[off + 3])


cdef inline bytes rd_bytes(const unsigned char[:] b,
                           Py_ssize_t start,
                           Py_ssize_t stop):
    """Copy a slice of a parse buffer straight into a bytes object.

    ``bytes(mv[a:b])`` on a typed memoryview allocates a whole intermediate
    memoryview object per slice, which measured slower than the
    ``array_slice.tobytes()`` it was meant to replace. This is one
    allocation and one memcpy.

    Deliberately **not** ``nogil``, unlike rd_u16/rd_u32: it allocates a
    Python bytes object, so it never can be. That is why no routing decode
    primitive returns bytes -- the primitives hand back offsets and the
    caller does this copy itself, holding the GIL.

    It also keeps its bounds check, deliberately, and carries no directive
    decorators -- one here would be silently dropped, exactly as rd_u16's
    were. The check is load-bearing in a way rd_u16's was not: ``stop`` is
    clamped to the buffer below, so all the check still catches is a negative
    ``start``, and unchecked that would copy ``stop - start`` bytes -- more
    than the buffer holds -- from memory *before* the buffer into a Python
    bytes object. On packet data that is a crash or a disclosure, not a wrong
    answer. Suppressing it is only worth doing together with an explicit
    ``if start < 0`` guard in the body, and only with a measurement: for a
    ``[:]`` slice the addressing is ``data + i * strides[0]`` either way, so
    what goes away is one compare and an error path, set against an
    allocation and a memcpy.

    :param b: the parse buffer.
    :param start: first byte to copy.
    :param stop: one past the last byte, or -1 for "to the end".
    :return: the bytes, or b'' if the range is empty.
    """
    cdef Py_ssize_t n = b.shape[0]
    if stop < 0 or stop > n:
        stop = n
    if start >= stop:
        return b''
    return PyBytes_FromStringAndSize(<const char*>&b[start], stop - start)


cdef inline void need_bytes(const unsigned char[:] b,
                            Py_ssize_t least,
                            str name) except *:
    """Raise if a parse buffer is too short for the header about to be read.

    ``rd_u16``/``rd_u32`` index with bounds and wraparound checking switched
    off -- in a ``with`` block, see rd_u16 for why that is not a decorator --
    so a truncated frame would read past the end of the buffer instead of
    failing. The struct.unpack calls these replaced raised struct.error on
    short input; this keeps truncated input an exception rather than
    undefined behaviour.

    Worth knowing when reading the history: this paragraph claimed the same
    thing from the day it was written, but the suppression it referred to was
    a decorator on a ``cdef inline`` in this .pxd and was therefore dropped
    on the floor -- the readers were bounds-checked the whole time, and this
    docstring only became true when they were rewritten to use a ``with``
    block. rd_bytes keeps its check on purpose; see it for the reason.

    :param b: the parse buffer.
    :param least: minimum number of bytes the caller is about to read.
    :param name: layer name, used in the error message.
    """
    if b.shape[0] < least:
        raise ValueError('%s: truncated packet, need at least %d bytes, '
                         'got %d' % (name, least, b.shape[0]))


cdef inline bint _have_range(Py_ssize_t start, Py_ssize_t end,
                             Py_ssize_t least) nogil:
    """Soft bounds check for the never-raise routing codecs.

    The routing analogue of _need_range: it returns whether at least ``least``
    bytes are available in ``[start, end)`` rather than raising when they are
    not, so a codec can stop cleanly on a short header, flag itself malformed,
    and preserve the remainder instead of aborting the whole parse.

    Here rather than in inetpkt.pyx, where it started, for the reason the
    readers above are here: Cython inlines a ``cdef inline`` function into
    another module only when its body is in the .pxd, and the routing engine's
    decoders cimport this. ``nogil`` for the same reason rd_u16 is -- it is
    three integer comparisons and touches no Python object.

    :param start: first readable offset.
    :param end: one past the last readable offset.
    :param least: minimum number of bytes the caller is about to read.
    :return: 1 when the bytes are present, 0 otherwise.
    """
    return start >= 0 and (end - start) >= least


# --- Shared address formatting ----------------------------------------------
# Here for the same reason the readers above are: protos/dhcp.pyx and
# protos/netflow.pyx each grew their own IPv4 formatter because inetpkt's was
# private to inetpkt.pyx, and both of theirs were slower than this one.

# The dot separator and the digit base as their ASCII code points -- Cython
# has no character literal. 15 characters is the widest dotted quad, and the
# buffer below is exactly that size.
DEF ASCII_DOT = 0x2e
DEF ASCII_ZERO = 0x30
DEF IPV4_TEXT_LEN = 15


cdef inline str _fmt_ipv4_buf(const unsigned char *src):
    """Format 4 address bytes as dot notation, entirely in C.

    socket.inet_ntoa and the platform's inet_ntop both do this correctly, but
    the first is a Python call taking a bytes argument and the second costs
    more than writing the four octets does: measured on macOS, inet_ntop
    alone is ~110ns of the ~136ns a formatted address used to take, against
    ~26ns here. Addresses are never read once -- a NetFlow v9 capture can
    carry hundreds of thousands of them -- so the difference is the decode.

    The caller owns the bounds check: 4 readable bytes are assumed. Callers
    holding a Python object rather than a pointer should wrap this in the
    length test their own error contract needs. Note that ``src`` is a raw C
    pointer, so Cython emits no bounds or wraparound checking for ``src[i]``
    to begin with -- there is nothing here for a ``boundscheck`` directive to
    switch off, and adding one would change no generated code.

    :param src: at least 4 readable bytes of address.
    :return: the address as a str, e.g. '10.1.2.3'.
    """
    cdef char out[IPV4_TEXT_LEN]
    cdef Py_ssize_t i, j = 0
    cdef unsigned char octet

    for i in range(4):              # IPV4_LEN, as a C loop bound
        if i:
            out[j] = ASCII_DOT
            j += 1
        octet = src[i]
        if octet >= 100:
            out[j] = ASCII_ZERO + octet // 100
            j += 1
        if octet >= 10:
            out[j] = ASCII_ZERO + (octet // 10) % 10
            j += 1
        out[j] = ASCII_ZERO + octet % 10
        j += 1
    return PyUnicode_DecodeASCII(out, j, NULL)


# --- Serialization writer ---------------------------------------------------
# pkt2net used to build each layer's bytes on its own and hand them up to the
# layer above, which concatenated them into a new bytes object -- so the
# payload of an N layer frame was copied N times, and the checksum paths
# copied it once more to build their checksum input. Every layer now appends
# into one growable buffer instead and patches its length and checksum fields
# back in place once the payload behind them is known (plan item C).
#
# The buffer is raw malloc'd memory rather than a bytearray so the field
# writers below inline to a couple of stores with no Python level call.
# Being a raw ``unsigned char *`` also means the writers' stores carry no
# bounds or wraparound checking in the first place: w_grow is the only thing
# standing between them and the end of the buffer, and a boundscheck
# directive here would generate nothing.

@cython.final
cdef class PktWriter:
    cdef:
        unsigned char *b
        Py_ssize_t n
        Py_ssize_t cap
        bint in_use
        # The pseudo header the innermost enclosing IP (ph4) or IP6 (ph6)
        # layer of this write hands its TCP, UDP or ICMPv6 payload, or None
        # outside any IP layer. Carried here rather than in the kwargs dict,
        # which belongs to the caller and is often reused across packets.
        object ph4
        object ph6


cdef int w_grow(PktWriter w, Py_ssize_t need) except -1

cdef PktWriter w_acquire()

cdef void w_release(PktWriter w)


cdef inline int w_u8(PktWriter w, unsigned char v) except -1:
    """Append one byte."""
    if w.n + 1 > w.cap:
        w_grow(w, w.n + 1)
    w.b[w.n] = v
    w.n += 1
    return 0


cdef inline int w_u16(PktWriter w, uint16_t v) except -1:
    """Append a 16 bit word in network order."""
    if w.n + 2 > w.cap:
        w_grow(w, w.n + 2)
    w.b[w.n] = <unsigned char>(v >> 8)
    w.b[w.n + 1] = <unsigned char>(v & 0xff)
    w.n += 2
    return 0


cdef inline int w_u32(PktWriter w, uint32_t v) except -1:
    """Append a 32 bit word in network order."""
    if w.n + 4 > w.cap:
        w_grow(w, w.n + 4)
    w.b[w.n] = <unsigned char>(v >> 24)
    w.b[w.n + 1] = <unsigned char>((v >> 16) & 0xff)
    w.b[w.n + 2] = <unsigned char>((v >> 8) & 0xff)
    w.b[w.n + 3] = <unsigned char>(v & 0xff)
    w.n += 4
    return 0


cdef inline int w_raw(PktWriter w, const unsigned char *p,
                      Py_ssize_t k) except -1:
    """Append k bytes read straight out of C memory."""
    if k <= 0:
        return 0
    if w.n + k > w.cap:
        w_grow(w, w.n + k)
    memcpy(w.b + w.n, p, k)
    w.n += k
    return 0


cdef inline int w_bytes(PktWriter w, bytes v) except -1:
    """Append a bytes object with no intermediate copy."""
    return w_raw(w, <const unsigned char*>PyBytes_AS_STRING(v),
                 PyBytes_GET_SIZE(v))


cdef inline int w_zeros(PktWriter w, Py_ssize_t k) except -1:
    """Append k zero bytes -- header placeholders and frame padding."""
    if k <= 0:
        return 0
    if w.n + k > w.cap:
        w_grow(w, w.n + k)
    memset(w.b + w.n, 0, k)
    w.n += k
    return 0


cdef inline void w_set_u16(PktWriter w, Py_ssize_t off, uint16_t v):
    """Overwrite an already written 16 bit field.

    This is what makes the single buffer work: a length or checksum field is
    emitted as a placeholder, the payload behind it is written, and the real
    value is stored back into its slot instead of the header being rebuilt.
    """
    w.b[off] = <unsigned char>(v >> 8)
    w.b[off + 1] = <unsigned char>(v & 0xff)


cdef inline bytes w_take(PktWriter w, Py_ssize_t start):
    """Copy everything written from ``start`` onwards out as bytes."""
    return PyBytes_FromStringAndSize(<const char*>(w.b + start), w.n - start)



cdef:
    unsigned char IPV4_LEN
    unsigned char IPV4_VER
    unsigned char IPV4_MIN_HDR_LEN
    unsigned char IPV6_LEN
    unsigned char IPV6_VER
    unsigned char MAC_LEN
    # ARP
    unsigned char ARP_TYPE_ETH
    unsigned char ARP_OP_REQUEST
    unsigned char ARP_OP_REPLY
    unsigned char ARP_OP_RARP_REQUEST
    unsigned char ARP_OP_RARP_REPLY
    unsigned char ARP_OP_DYN_RARP_REQUEST
    unsigned char ARP_OP_DYN_RARP_REPLY
    unsigned char ARP_OP_DYN_RARP_ERR
    unsigned char ARP_OP_INV_REQUEST
    unsigned char ARP_OP_INV_REPLY
    unsigned char ARP_OP_NAK
    # ETHERTYPES
    uint16_t ETH_TYPE_IPV4
    uint16_t ETH_TYPE_ARP
    uint16_t ETH_TYPE_RARP
    uint16_t ETH_TYPE_8021Q
    uint16_t ETH_TYPE_IPV6
    uint16_t ETH_TYPE_MPLS_UCAST
    uint16_t ETH_TYPE_MPLS_MCAST
    # MPLS
    Py_ssize_t MPLS_MAX_STACK_DEPTH
    # TCP
    unsigned char TCP_MIN_DATA_OFFSET
    Py_ssize_t TCP_QUOTE_LEN
    # ICMP
    unsigned char ICMP_TYPE_ECHO_REPLY
    unsigned char ICMP_TYPE_DU
    unsigned char ICMP_TYPE_SRC_QUENCH
    unsigned char ICMP_TYPE_REDIR
    unsigned char ICMP_TYPE_ECHO
    unsigned char ICMP_TYPE_TIME_EX
    unsigned char ICMP_TYPE_PER_PROB
    unsigned char ICMP_TYPE_TS
    unsigned char ICMP_TYPE_TS_REPLY
    unsigned char ICMP_TYPE_INFO
    unsigned char ICMP_TYPE_INFO_REPLY
    unsigned char ICMP_DU_CODE_NET_UNREACH
    unsigned char ICMP_DU_CODE_HOST_UNREACH
    unsigned char ICMP_DU_CODE_PROTO_UNREACH
    unsigned char ICMP_DU_CODE_PORT_UNREACH
    unsigned char ICMP_DU_CODE_FRAG_NEEDED
    unsigned char ICMP_DU_CODE_SRC_RT_FAIL
    unsigned char ICMP_DU_CODE_DEST_NET_UNKNOWN
    unsigned char ICMP_DU_CODE_DEST_HOST_UNKNOWN
    unsigned char ICMP_DU_CODE_SRC_HOST_ISOLATED
    unsigned char ICMP_DU_CODE_NET_ADMIN_PROHIBIT
    unsigned char ICMP_DU_CODE_HOST_ADMIN_PROHIBIT
    unsigned char ICMP_DU_CODE_NET_TOS_UNREACH
    unsigned char ICMP_DU_CODE_HOST_TOS_UNREACH
    unsigned char ICMP_DU_CODE_COMMS_ADMIN_PROHIBIT
    unsigned char ICMP_DU_CODE_HOST_PRECEDENCE
    unsigned char ICMP_DU_CODE_PRECEDENCE_CUTOFF
    unsigned char ICMP_REDIR_CODE_NET
    unsigned char ICMP_REDIR_CODE_HOST
    unsigned char ICMP_REDIR_CODE_NET_TOS
    unsigned char ICMP_REDIR_CODE_HOST_TOS
    unsigned char ICMP_TIME_EX_CODE_TTL_EXCEEDED
    unsigned char ICMP_TIME_EX_CODE_FRAG_EXCEEDED
    unsigned char ICMP_PER_PROB_CODE_POINTER
    unsigned char ICMP_PER_PROB_CODE_OPTION_MISSING
    unsigned char ICMP_PER_PROB_CODE_LENGTH
    # IGMP
    unsigned char IGMP_MEMBER_QUERY
    unsigned char IGMP_V1_MEMBER_REPORT
    unsigned char IGMP_V2_MEMBER_REPORT
    unsigned char IGMP_V3_MEMBER_REPORT
    unsigned char IGMP_LEAVE_GROUP
    # PROTO IDs
    unsigned char PROTO_IGMP
    unsigned char PROTO_ICMP
    unsigned char PROTO_TCP
    unsigned char PROTO_UDP
    unsigned char PROTO_GRE
    unsigned char PROTO_OSPF
    unsigned char PROTO_ICMPV6
    unsigned char IPV6_HDR_LEN
    # ICMPv6 message types (RFC 4443, RFC 4861, RFC 2710, RFC 3810)
    unsigned char ICMP6_DST_UNREACH
    unsigned char ICMP6_PKT_TOO_BIG
    unsigned char ICMP6_TIME_EXCEEDED
    unsigned char ICMP6_PARAM_PROB
    unsigned char ICMP6_ECHO_REQUEST
    unsigned char ICMP6_ECHO_REPLY
    unsigned char ICMP6_MLD_QUERY
    unsigned char ICMP6_MLD_REPORT
    unsigned char ICMP6_MLD_DONE
    unsigned char ICMP6_ND_ROUTER_SOLICIT
    unsigned char ICMP6_ND_ROUTER_ADVERT
    unsigned char ICMP6_ND_NEIGHBOR_SOLICIT
    unsigned char ICMP6_ND_NEIGHBOR_ADVERT
    unsigned char ICMP6_ND_REDIRECT
    unsigned char ICMP6_MLDV2_REPORT
    # Neighbor Discovery option types
    unsigned char ICMP6_OPT_SRC_LLADDR
    unsigned char ICMP6_OPT_TGT_LLADDR
    unsigned char ICMP6_OPT_PREFIX_INFO
    unsigned char ICMP6_OPT_REDIR_HDR
    unsigned char ICMP6_OPT_MTU
    # PACKET QUERY TYPES
    unsigned char PQ_PKT
    unsigned char PQ_ETH
    unsigned char PQ_FRAME
    unsigned char PQ_ICMP
    unsigned char PQ_IGMP
    unsigned char PQ_IGMPv3GroupRecord
    uint16_t PQ_IP
    uint16_t PQ_IP6
    unsigned char PQ_TCP
    unsigned char PQ_UDP
    unsigned char PQ_ICMPV6
    uint16_t PQ_ARP
    uint16_t PQ_MPLS
    unsigned char PQ_GRE
    unsigned char PQ_OSPF
    uint16_t PQ_NETFLOW_SIMPLE
    uint16_t PQ_ICMP6OPT
    uint16_t PQ_MLDV2_ADDRESS_RECORD
    uint16_t PQ_OSPFV3
    unsigned char PQ_BGP
    uint16_t PQ_RIP
    uint16_t PQ_RIPNG
    uint16_t PQ_HSRP
    uint16_t PQ_NULLPKT
    unsigned char PTR_VAL
    object offset_re
    char NOT_FOUND = -1
    unsigned char MIN_FRAME_SIZE

cdef uint16_t checksum(const unsigned char[:] data)

cdef unsigned char is_ipv4(str ip)

cdef unsigned char is_ipv6(str ip)

cdef void set_short_nibble(uint16_t* short_word,
                           unsigned char nibble,
                           unsigned char offset)

cdef void set_char_nibble(unsigned char* char_word,
                          unsigned char nibble,
                          unsigned char offset)

cdef uint16_t get_short_nibble(uint16_t short_word,
                               unsigned char offset)

cdef unsigned char get_char_nibble(unsigned char char_word,
                                   unsigned char offset)

cdef void set_bit(uint16_t* flags, unsigned char offset)

cdef void set_word_bit(uint32_t* flags, unsigned char offset)

cdef void set_cbit(unsigned char* flags, unsigned char offset)

cdef void unset_bit(uint16_t* flags, unsigned char offset)

cdef void unset_word_bit(uint32_t* flags, unsigned char offset)

cdef void unset_cbit(unsigned char* flags, unsigned char offset)

cdef class IP_CONST:
    cdef:
        readonly unsigned char IPV4_LEN
        readonly unsigned char IPV4_VER
        readonly unsigned char IPV4_MIN_HDR_LEN
        readonly unsigned char IPV6_LEN
        readonly unsigned char IPV6_VER
        readonly unsigned char MAC_LEN
        readonly unsigned char ARP_TYPE_ETH
        readonly unsigned char ARP_OP_REQUEST
        readonly unsigned char ARP_OP_REPLY
        readonly unsigned char ARP_OP_RARP_REQUEST
        readonly unsigned char ARP_OP_RARP_REPLY
        readonly unsigned char ARP_OP_DYN_RARP_REQUEST
        readonly unsigned char ARP_OP_DYN_RARP_REPLY
        readonly unsigned char ARP_OP_DYN_RARP_ERR
        readonly unsigned char ARP_OP_INV_REQUEST
        readonly unsigned char ARP_OP_INV_REPLY
        readonly unsigned char ARP_OP_NAK
        readonly uint16_t ETH_TYPE_IPV4
        readonly uint16_t ETH_TYPE_ARP
        readonly uint16_t ETH_TYPE_RARP
        readonly uint16_t ETH_TYPE_8021Q
        readonly uint16_t ETH_TYPE_IPV6
        readonly uint16_t ETH_TYPE_MPLS_UCAST
        readonly uint16_t ETH_TYPE_MPLS_MCAST
        readonly Py_ssize_t MPLS_MAX_STACK_DEPTH
        readonly unsigned char TCP_MIN_DATA_OFFSET
        readonly Py_ssize_t TCP_QUOTE_LEN
        readonly unsigned char ICMP_TYPE_ECHO_REPLY
        readonly unsigned char ICMP_TYPE_DU
        readonly unsigned char ICMP_TYPE_SRC_QUENCH
        readonly unsigned char ICMP_TYPE_REDIR
        readonly unsigned char ICMP_TYPE_ECHO
        readonly unsigned char ICMP_TYPE_TIME_EX
        readonly unsigned char ICMP_TYPE_PER_PROB
        readonly unsigned char ICMP_TYPE_TS
        readonly unsigned char ICMP_TYPE_TS_REPLY
        readonly unsigned char ICMP_TYPE_INFO
        readonly unsigned char ICMP_TYPE_INFO_REPLY
        readonly unsigned char ICMP_DU_CODE_NET_UNREACH
        readonly unsigned char ICMP_DU_CODE_HOST_UNREACH
        readonly unsigned char ICMP_DU_CODE_PROTO_UNREACH
        readonly unsigned char ICMP_DU_CODE_PORT_UNREACH
        readonly unsigned char ICMP_DU_CODE_FRAG_NEEDED
        readonly unsigned char ICMP_DU_CODE_SRC_RT_FAIL
        readonly unsigned char ICMP_DU_CODE_DEST_NET_UNKNOWN
        readonly unsigned char ICMP_DU_CODE_DEST_HOST_UNKNOWN
        readonly unsigned char ICMP_DU_CODE_SRC_HOST_ISOLATED
        readonly unsigned char ICMP_DU_CODE_NET_ADMIN_PROHIBIT
        readonly unsigned char ICMP_DU_CODE_HOST_ADMIN_PROHIBIT
        readonly unsigned char ICMP_DU_CODE_NET_TOS_UNREACH
        readonly unsigned char ICMP_DU_CODE_HOST_TOS_UNREACH
        readonly unsigned char ICMP_DU_CODE_COMMS_ADMIN_PROHIBIT
        readonly unsigned char ICMP_DU_CODE_HOST_PRECEDENCE
        readonly unsigned char ICMP_DU_CODE_PRECEDENCE_CUTOFF
        readonly unsigned char ICMP_REDIR_CODE_NET
        readonly unsigned char ICMP_REDIR_CODE_HOST
        readonly unsigned char ICMP_REDIR_CODE_NET_TOS
        readonly unsigned char ICMP_REDIR_CODE_HOST_TOS
        readonly unsigned char ICMP_TIME_EX_CODE_TTL_EXCEEDED
        readonly unsigned char ICMP_TIME_EX_CODE_FRAG_EXCEEDED
        readonly unsigned char ICMP_PER_PROB_CODE_POINTER
        readonly unsigned char ICMP_PER_PROB_CODE_OPTION_MISSING
        readonly unsigned char ICMP_PER_PROB_CODE_LENGTH
        readonly unsigned char IGMP_MEMBER_QUERY
        readonly unsigned char IGMP_V1_MEMBER_REPORT
        readonly unsigned char IGMP_V2_MEMBER_REPORT
        readonly unsigned char IGMP_V3_MEMBER_REPORT
        readonly unsigned char IGMP_LEAVE_GROUP
        readonly unsigned char PROTO_ICMP
        readonly unsigned char PROTO_IGMP
        readonly unsigned char PROTO_TCP
        readonly unsigned char PROTO_UDP
        readonly unsigned char PROTO_GRE
        readonly unsigned char PROTO_OSPF
        readonly unsigned char PROTO_ICMPV6
        readonly unsigned char IPV6_HDR_LEN
        readonly unsigned char ICMP6_DST_UNREACH
        readonly unsigned char ICMP6_PKT_TOO_BIG
        readonly unsigned char ICMP6_TIME_EXCEEDED
        readonly unsigned char ICMP6_PARAM_PROB
        readonly unsigned char ICMP6_ECHO_REQUEST
        readonly unsigned char ICMP6_ECHO_REPLY
        readonly unsigned char ICMP6_MLD_QUERY
        readonly unsigned char ICMP6_MLD_REPORT
        readonly unsigned char ICMP6_MLD_DONE
        readonly unsigned char ICMP6_ND_ROUTER_SOLICIT
        readonly unsigned char ICMP6_ND_ROUTER_ADVERT
        readonly unsigned char ICMP6_ND_NEIGHBOR_SOLICIT
        readonly unsigned char ICMP6_ND_NEIGHBOR_ADVERT
        readonly unsigned char ICMP6_ND_REDIRECT
        readonly unsigned char ICMP6_MLDV2_REPORT
        readonly unsigned char ICMP6_OPT_SRC_LLADDR
        readonly unsigned char ICMP6_OPT_TGT_LLADDR
        readonly unsigned char ICMP6_OPT_PREFIX_INFO
        readonly unsigned char ICMP6_OPT_REDIR_HDR
        readonly unsigned char ICMP6_OPT_MTU
        readonly unsigned char PQ_PKT
        readonly unsigned char PQ_ETH
        readonly unsigned char PQ_FRAME
        readonly unsigned char PQ_ICMP
        readonly unsigned char PQ_IGMP
        readonly unsigned char PQ_IGMPv3GroupRecord
        readonly uint16_t PQ_IP
        readonly uint16_t PQ_IP6
        readonly unsigned char PQ_TCP
        readonly unsigned char PQ_UDP
        readonly unsigned char PQ_ICMPV6
        readonly uint16_t PQ_ARP
        readonly uint16_t PQ_MPLS
        readonly unsigned char PQ_GRE
        readonly unsigned char PQ_OSPF
        readonly uint16_t PQ_NETFLOW_SIMPLE
        readonly uint16_t PQ_ICMP6OPT
        readonly uint16_t PQ_MLDV2_ADDRESS_RECORD
        readonly uint16_t PQ_OSPFV3
        readonly unsigned char PQ_BGP
        readonly uint16_t PQ_RIP
        readonly uint16_t PQ_RIPNG
        readonly uint16_t PQ_HSRP
        readonly uint16_t PQ_NULLPKT

cdef class PKT:
    cdef:
        dict _l7_ports
        object _decode_context, _decode_exporter
        # Bytes that followed this layer's own declared length. A layer whose
        # header carries a length field parses only that many bytes and keeps
        # whatever the frame had behind them here, so Ethernet padding stays
        # out of the payload without being lost on the way back to the wire.
        bytes _trailer
        public dict query_field_map
        public str pkt_name
        public uint16_t pq_type
        public tuple query_fields

    cdef void _base_l7(self, dict kwargs)

    cpdef PKT get_layer(self, str name, int instance=*, int found=*)

    cpdef PKT get_layer_by_type(self,
                                uint16_t pq_type,
                                int instance=*,
                                int found=*)

    cpdef bytes pkt2net(self, dict kwargs)

    # Append this layer, and everything below it, to a shared output buffer.
    # The base implementation bridges to pkt2net so classes that have not
    # been converted to the writer still serialize correctly.
    cdef int _write(self, PktWriter w, dict kwargs) except -1

    cpdef tuple from_buffer(self, tuple args, dict kwargs)

    cpdef object get_field_val(self, str field)


# Declared here rather than only in the .pyx so protos/dns.pyx can serialize
# through the same shared buffer instead of building its own bytes and going
# back through the PKT._write bridge.
cdef bytes _serialize(PKT p, dict kwargs)


cdef class ARP(PKT):
    cdef:
        # _raw is set only on the non standard hardware/proto length branch,
        # which pkt2net cannot re-pack and so hands straight back. Every
        # other class parses its buffer inside __init__ and keeps nothing.
        bytes _raw
        array _sender_hw_addr, _target_hw_addr
        uint16_t _operation
        public uint16_t hardware_type, proto_type,
        public unsigned char hardware_len, proto_len
        public str sender_proto_addr, target_proto_addr

    cpdef bytes pkt2net(self, dict kwargs)

    cdef int _write(self, PktWriter w, dict kwargs) except -1

    cpdef object get_field_val(self, str field)


cdef class NullPkt(PKT):
    cdef:
        # Public construction stores content directly in _payload. Transport
        # parsing instead retains one immutable owner and a range into it.
        bytes _payload
        bytes _owner
        Py_ssize_t _start, _length

    cdef bytes _payload_bytes(self)

    cpdef bytes pkt2net(self, dict kwargs)

    cdef int _write(self, PktWriter w, dict kwargs) except -1

    cpdef object get_field_val(self, str field)


cdef class Ip4Ph:
    cdef:
        public bytes src, dst
        public unsigned char reserved, proto
        public uint16_t payload_len


cdef class Ip6Ph:
    cdef:
        public bytes src, dst
        public unsigned char nh


cdef class NetflowSimple(PKT):
    cdef:
        public uint16_t version, count
        public uint32_t sys_uptime, unix_secs, unix_nano_seconds
        public bytes payload

    cpdef bytes pkt2net(self, dict kwargs)

    cdef int _write(self, PktWriter w, dict kwargs) except -1

    cpdef object get_field_val(self, str field)


cdef class UDP(PKT):

    cdef:
        public uint16_t sport, dport, ulen, checksum
        public PKT payload

    cpdef bytes pkt2net(self, dict kwargs)

    cdef int _write(self, PktWriter w, dict kwargs) except -1

    cdef app_layer(self, array buf)

    cpdef object get_field_val(self, str field)


cdef class TCP(PKT):

    cdef:
        public uint16_t sport, dport, window, checksum, urg_ptr, ws_len
        uint16_t _off_flags
        public uint32_t sequence, acknowledgment
        bytes _options, _pad
        public PKT payload

    cpdef bytes pkt2net(self, dict kwargs)

    cdef int _write(self, PktWriter w, dict kwargs) except -1

    cdef app_layer(self, array buf)

    cpdef object get_field_val(self, str field)


cdef class IGMPGroupRecord(PKT):
    cdef:
        public unsigned char type, aux_data_len
        public bytes aux_data
        public uint16_t num_src
        bytes _group_address, _source_addresses

    cpdef object get_field_val(self, str field)

    cpdef bytes pkt2net(self, dict kwargs)

    cdef int _write(self, PktWriter w, dict kwargs) except -1


cdef class IGMP(PKT):
    cdef:
        public unsigned char version, type, max_resp, qqic, reserved1
        public uint16_t checksum, num_records
        public list group_records
        public uint16_t reserved2
        unsigned char _s_qrv
        bytes _group_address, _source_addresses

    cpdef object get_field_val(self, str field)

    cpdef bytes pkt2net(self, dict kwargs)

    cdef int _write(self, PktWriter w, dict kwargs) except -1


cdef class ICMP(PKT):
    cdef:
        public array data
        # Only the unsupported-type fallback keeps its bytes, so pkt2net can
        # hand back exactly what came in.
        bytes _raw
        bint have_data
        public unsigned char type, code, pointer
        public uint16_t checksum, identifier, sequence, mtu
        public uint32_t orig_ts, rec_ts, trans_ts
        public PKT hdr_pkt
        public bytes echo_data
        bytes _address

    cpdef object get_field_val(self, str field)

    cpdef bytes pkt2net(self, dict kwargs)

    cdef int _write(self, PktWriter w, dict kwargs) except -1

cdef class IP(PKT):

    cdef:
        bytes _src, _dst
        array _pad
        uint16_t _flags_offset
        unsigned char _version_iphl, _proto
        Ip4Ph ipv4_pheader

        public unsigned char ttl, tos
        public uint16_t checksum, total_len, ident
        public PKT payload
        public bytes options


    cpdef bytes pkt2net(self, dict kwargs)

    cdef int _write(self, PktWriter w, dict kwargs) except -1

    cpdef object get_field_val(self, str field)


cdef class IP6(PKT):

    cdef:
        bytes _src, _dst
        uint32_t _v_tc_flow
        unsigned char _nh, _upper_proto
        bytes _ext_hdrs
        Ip6Ph ipv6_pheader

        public unsigned char hop_limit
        public uint16_t payload_len
        public PKT payload
        # True when the extension header chain ran past the bytes present,
        # so the real upper layer protocol could not be reached and the
        # remainder was kept as opaque bytes. The walk used to stop at that
        # point without telling anyone, and since the last next-header value
        # it held was always an extension header the payload landed in the
        # same fall through branch a genuinely unknown protocol would - the
        # two were indistinguishable to a caller.
        readonly bint ext_hdrs_truncated

    cpdef bytes pkt2net(self, dict kwargs)

    cdef int _write(self, PktWriter w, dict kwargs) except -1

    cpdef object get_field_val(self, str field)


cdef class ICMP6Opt(PKT):
    cdef:
        # The option value exactly as it appeared on the wire -- everything
        # after the 2 byte type/length header, including any padding the
        # sender used to reach the 8 byte boundary. Keeping it verbatim is
        # what lets an option this class does not interpret round trip.
        bytes _data
        public unsigned char type, length

    cpdef bytes pkt2net(self, dict kwargs)

    cdef int _write(self, PktWriter w, dict kwargs) except -1

    cpdef object get_field_val(self, str field)


cdef class MLDv2AddressRecord(PKT):
    cdef:
        public unsigned char type, aux_data_len
        public bytes aux_data
        public uint16_t num_src
        bytes _multicast_address, _source_addresses

    cpdef bytes pkt2net(self, dict kwargs)

    cdef int _write(self, PktWriter w, dict kwargs) except -1

    cpdef object get_field_val(self, str field)


cdef class ICMP6(PKT):
    cdef:
        bytes _body
        public unsigned char type, code
        public uint16_t checksum, identifier, sequence
        public bytes echo_data
        # Error messages (1-4): the 32 bit word between the header and the
        # packet that provoked the error. Unused for types 1 and 3, the MTU
        # for type 2 and the pointer for type 4 -- see the mtu and pointer
        # properties.
        uint32_t _err_word
        public PKT hdr_pkt
        # Neighbor Discovery (133-137)
        public unsigned char cur_hop_limit
        public uint16_t router_lifetime
        public uint32_t reachable_time, retrans_timer
        unsigned char _ra_flags, _na_flags
        bytes _target_address, _dest_address
        public list options
        # MLD (130-132) and MLDv2 (130 long form, 143)
        public uint16_t max_resp, num_src, num_records
        public unsigned char qqic, mld_version
        unsigned char _s_qrv
        bytes _multicast_address, _source_addresses
        public list records

    cdef int _parse_options_buffer(self, array buf,
                                   Py_ssize_t off) except -1
    cdef int _parse_options(self, bytes owner, const unsigned char[:] mv,
                            Py_ssize_t off, Py_ssize_t end) except -1

    cpdef bytes pkt2net(self, dict kwargs)

    cdef int _write(self, PktWriter w, dict kwargs) except -1

    cpdef object get_field_val(self, str field)


cdef class MPLS(PKT):
    cdef:
        uint32_t _data
        public PKT payload

    cpdef bytes pkt2net(self, dict kwargs)

    cdef int _write(self, PktWriter w, dict kwargs) except -1

    cpdef object get_field_val(self, str field)


cdef class Ethernet(PKT):

    cdef:
        array _src_mac, _dst_mac
        uint16_t _tci
        public uint16_t type, tpid
        public PKT payload

    cpdef bytes pkt2net(self, dict kwargs)

    cdef int _write(self, PktWriter w, dict kwargs) except -1

    cpdef object get_field_val(self, str field)


cdef class GRE(PKT):
    cdef:
        # Set only on the malformed path to the exact parsed byte range, so a
        # truncated or unparsable GRE re-serializes to what came in rather than
        # to a reconstructed header (the option words are gone, so they cannot
        # be rebuilt from the flag bits). Mirrors ARP._raw.
        bytes _raw
        # Raw first two header bytes: C|R|K|S|s|Recur|A|Flags|Ver, kept whole so
        # reserved bits round-trip untouched. Presence bits are read from here
        # and exposed through the c/k/s/ack/version properties.
        uint16_t _flags
        # 16 bits following the checksum, present only when C is set.
        uint16_t _reserved1
        public uint16_t proto
        public uint16_t checksum
        public uint32_t key
        # NVGRE (RFC 7637) reinterpretation of the key: 24-bit VSID and 8-bit
        # FlowID. Populated from key whenever K is set.
        public uint32_t vsid
        public unsigned char flowid
        public uint32_t sequence
        public uint32_t ack
        # Set when a header field was truncated. Readonly from Python; the
        # decoder writes it. This is the malformed-flag convention every later
        # routing protocol inherits.
        readonly bint malformed
        public PKT payload

    cpdef bytes pkt2net(self, dict kwargs)

    cdef int _write(self, PktWriter w, dict kwargs) except -1

    cpdef object get_field_val(self, str field)


cdef class OSPFLSA(PKT):
    # One class for OSPFv2 and OSPFv3 LSAs. The 20-byte header is decoded; the
    # body is decoded to Wireshark depth into ``fields`` and kept whole in
    # ``_raw`` so the LSA re-serializes byte for byte. ``_v3`` selects the
    # OSPFv3 header shape and value_string table.
    cdef:
        bytes _raw
        bytes _ls_id, _advrouter
        bint _v3
        readonly bint malformed
        public uint16_t ls_age
        public unsigned char options
        public uint16_t ls_type
        public uint32_t seqnum
        public uint16_t chksum
        public uint16_t length
        public dict fields
        public PKT payload

    cpdef bytes pkt2net(self, dict kwargs)

    cdef int _write(self, PktWriter w, dict kwargs) except -1

    cpdef object get_field_val(self, str field)


cdef class OSPFv2(PKT):
    # OSPFv2 (RFC 2328) over IPv4 proto 89. Follows the GRE never-raise/_raw
    # contract: a parsed packet keeps its exact bytes and re-serializes them
    # verbatim, rebuilding length/checksum only under a pkt2net ``update``.
    cdef:
        bytes _raw
        bytes _srcrouter, _area_id, _auth, _body
        readonly bint malformed
        public unsigned char version, type
        public uint16_t length, checksum, auth_type
        public uint32_t auth_crypt_seq
        public unsigned char auth_key_id, auth_data_len
        public dict body
        public list lsas
        public PKT payload

    cpdef bytes pkt2net(self, dict kwargs)

    cdef int _write(self, PktWriter w, dict kwargs) except -1

    cpdef object get_field_val(self, str field)


cdef class OSPFv3(PKT):
    # OSPFv3 (RFC 5340) over IPv6 next-header 89. No per-packet auth fields;
    # the 24-bit options live in the bodies. RFC 7166 auth trailer (when past
    # the packet length) is decoded into ospf.at.* and preserved for round-trip.
    cdef:
        bytes _raw
        bytes _srcrouter, _area_id, _body
        readonly bint malformed
        public unsigned char version, type, instance_id
        public uint16_t length, checksum
        public uint32_t options
        public dict body
        public list lsas
        public PKT payload

    cpdef bytes pkt2net(self, dict kwargs)

    cdef int _write(self, PktWriter w, dict kwargs) except -1

    cpdef object get_field_val(self, str field)


cdef class BGPParam(PKT):
    # One decoded BGP sub-structure: an OPEN capability or an UPDATE path
    # attribute. The bytes are kept whole in ``_raw`` so the parent BGP message
    # re-serializes byte for byte; decoded fields land in ``fields`` keyed by
    # their Wireshark ``bgp.*`` name.
    cdef:
        bytes _raw
        readonly bint malformed
        public dict fields
        public PKT payload

    cpdef bytes pkt2net(self, dict kwargs)

    cdef int _write(self, PktWriter w, dict kwargs) except -1

    cpdef object get_field_val(self, str field)


cdef class BGP(PKT):
    # BGP (RFC 4271 + extensions) over TCP 179, dispatched via l7_ports. Single
    # message codec (CRITICAL-1 Option A): one object decodes one message from
    # the marker; a multi-message buffer chains the remainder as a trailing BGP
    # payload. Follows the never-raise/_raw contract, re-serializing verbatim
    # and rebuilding only the 2-byte length under a pkt2net ``update``.
    cdef:
        bytes _raw
        bytes _marker, _body
        bint _add_path
        readonly bint malformed
        public unsigned char type
        public uint16_t length
        public dict body
        public list params
        public PKT payload

    cpdef bytes pkt2net(self, dict kwargs)

    cdef int _write(self, PktWriter w, dict kwargs) except -1

    cpdef object get_field_val(self, str field)


cdef class RtParam(PKT):
    # One decoded routing sub-structure shared by RIP/RIPng/HSRP: a RIP route
    # or authentication entry, a RIPng route table entry, or an HSRPv2 TLV.
    # The bytes are kept whole in ``_raw`` so the parent message re-serializes
    # byte for byte; decoded fields land in ``fields`` keyed by their Wireshark
    # name. Mirrors BGPParam.
    cdef:
        bytes _raw
        readonly bint malformed
        public dict fields
        public PKT payload

    cpdef bytes pkt2net(self, dict kwargs)

    cdef int _write(self, PktWriter w, dict kwargs) except -1

    cpdef object get_field_val(self, str field)


cdef class RIP(PKT):
    # RIP (RFC 1058 / 2453) over UDP 520, dispatched via l7_ports. Never-raise
    # / _raw contract; re-serializes verbatim and rebuilds from fields (plus an
    # optional Keyed-MD5 digest recompute) only under a pkt2net ``update``.
    cdef:
        bytes _raw, _body
        Py_ssize_t _digest_pos
        readonly bint malformed
        public unsigned char command, version
        public uint16_t routing_domain
        public dict fields
        public list entries
        public PKT payload

    cpdef bytes pkt2net(self, dict kwargs)

    cdef int _write(self, PktWriter w, dict kwargs) except -1

    cpdef object get_field_val(self, str field)


cdef class RIPng(PKT):
    # RIPng (RFC 2080) over UDP 521, dispatched via l7_ports. Never-raise /
    # _raw contract; re-serializes verbatim and rebuilds from fields only under
    # a pkt2net ``update``.
    cdef:
        bytes _raw, _body
        readonly bint malformed
        public unsigned char command, version
        public bytes reserved
        public dict fields
        public list rtes
        public PKT payload

    cpdef bytes pkt2net(self, dict kwargs)

    cdef int _write(self, PktWriter w, dict kwargs) except -1

    cpdef object get_field_val(self, str field)


cdef class HSRP(PKT):
    # HSRP v1 (RFC 2281) and v2 over UDP 1985, dispatched via l7_ports. One
    # class, both versions: byte 0 selects the fixed v1 layout (0x00) or the v2
    # TLV sequence (per scapy). One PQ_HSRP serves both, with disjoint hsrp.*
    # and hsrp2.* field namespaces. Never-raise / _raw verbatim round-trip.
    cdef:
        bytes _raw, _body
        readonly bint malformed
        public bint is_v2
        public unsigned char version
        public dict fields
        public list tlvs
        public PKT payload

    cpdef bytes pkt2net(self, dict kwargs)

    cdef int _write(self, PktWriter w, dict kwargs) except -1

    cpdef object get_field_val(self, str field)


# Private owner/range parser entry points.  Public constructors use these
# after normalizing bytes/array input to one immutable bytes owner.
cdef bytes _owned_buffer(tuple args, dict kwargs)
cdef int _decode_arp(ARP pkt, bytes owner, Py_ssize_t start,
                     Py_ssize_t end) except -1
cdef int _decode_netflow_simple(NetflowSimple pkt, bytes owner,
                                Py_ssize_t start,
                                Py_ssize_t end) except -1
# The ICMP, ICMPv6 and IGMP decoders take the caller's view of owner as
# well as owner itself: each used to acquire a fresh one, so an ICMPv6 ND
# message with N options acquired 2 + N views of the same buffer.
cdef int _decode_icmp(ICMP pkt, bytes owner, const unsigned char[:] mv,
                      Py_ssize_t start, Py_ssize_t end) except -1
cdef int _decode_igmp_group_record(IGMPGroupRecord pkt, bytes owner,
                                   const unsigned char[:] mv,
                                   Py_ssize_t start,
                                   Py_ssize_t end) except -1
cdef int _decode_igmp(IGMP pkt, bytes owner, const unsigned char[:] mv,
                      Py_ssize_t start, Py_ssize_t end,
                      object packet_len_arg) except -1
cdef int _decode_icmp6_opt(ICMP6Opt pkt, bytes owner,
                           const unsigned char[:] mv, Py_ssize_t start,
                           Py_ssize_t end) except -1
cdef int _decode_mldv2_address_record(MLDv2AddressRecord pkt, bytes owner,
                                      const unsigned char[:] mv,
                                      Py_ssize_t start,
                                      Py_ssize_t end) except -1
cdef int _decode_icmp6(ICMP6 pkt, bytes owner, const unsigned char[:] mv,
                       Py_ssize_t start, Py_ssize_t end) except -1
cdef int _decode_eth_ip_udp_fast(Ethernet pkt, bytes owner,
                                 const unsigned char[:] mv,
                                 Py_ssize_t end) except -1
cdef NullPkt _null_range(bytes owner, Py_ssize_t start,
                         Py_ssize_t end, dict l7_ports)
cdef PKT _l7_range(bytes owner, const unsigned char[:] mv,
                   Py_ssize_t start, Py_ssize_t end, dict l7_ports,
                   uint16_t sport, uint16_t dport,
                   object decode_context, object exporter_source,
                   str transport)
cdef int _decode_udp(UDP pkt, bytes owner,
                     const unsigned char[:] mv, Py_ssize_t start,
                     Py_ssize_t end, dict l7_ports) except -1
cdef int _decode_tcp(TCP pkt, bytes owner,
                     const unsigned char[:] mv, Py_ssize_t start,
                     Py_ssize_t end, dict l7_ports,
                     dict kwargs) except -1
cdef int _decode_ip(IP pkt, bytes owner,
                    const unsigned char[:] mv, Py_ssize_t start,
                    Py_ssize_t end, dict l7_ports) except -1
cdef unsigned char _walk_ip6_ext_range(
        const unsigned char[:] mv, Py_ssize_t start, Py_ssize_t end,
        unsigned char first_nh, Py_ssize_t *ext_len, bint *incomplete,
        bint *truncated)
cdef int _decode_ip6(IP6 pkt, bytes owner,
                     const unsigned char[:] mv, Py_ssize_t start,
                     Py_ssize_t end, dict l7_ports) except -1
cdef int _decode_mpls(MPLS pkt, bytes owner, const unsigned char[:] mv,
                      Py_ssize_t start, Py_ssize_t end,
                      dict l7_ports) except -1
cdef int _decode_gre(GRE pkt, bytes owner, const unsigned char[:] mv,
                     Py_ssize_t start, Py_ssize_t end,
                     dict l7_ports) except -1
cdef int _decode_ospfv2(OSPFv2 pkt, bytes owner, const unsigned char[:] mv,
                        Py_ssize_t start, Py_ssize_t end,
                        dict l7_ports) except -1
cdef int _decode_ospfv3(OSPFv3 pkt, bytes owner, const unsigned char[:] mv,
                        Py_ssize_t start, Py_ssize_t end,
                        dict l7_ports) except -1
cdef int _decode_bgp(BGP pkt, bytes owner, const unsigned char[:] mv,
                     Py_ssize_t start, Py_ssize_t end,
                     dict l7_ports) except -1

# --- BGP wire-level decode primitives ---------------------------------------
# Published so the routing engine's BGP codec parses through the same byte
# arithmetic the dissector in inetpkt.pyx does, and so packets/core/bgpcore.pyx
# can expose them to Python for unit tests and micro-benchmarks -- a cdef
# function is not callable from Python, so without that wrapper none of this
# could be tested directly.
#
# Note the deliberate absence of an ``except`` clause on every one of these:
# ``except -1`` on a nogil function makes Cython re-acquire the GIL after each
# call to check for an exception. Status is the return value instead -- 0/-1
# for the ``int`` primitives, next-offset/-1 for the iterators -- and results
# come back through the out-pointers. See the block comment above their
# definitions in inetpkt.pyx for the full contract, in particular that ``ve``
# is the end a length field *claims* while the return value is the next offset
# clamped into the buffer.
cdef int _bgp_msg_header(const unsigned char[:] mv, Py_ssize_t s, Py_ssize_t e,
                         uint16_t *length, unsigned char *mtype) nogil
cdef int _bgp_open_fixed(const unsigned char[:] mv, Py_ssize_t o, Py_ssize_t e,
                         bint allow_ext, unsigned char *ver, uint16_t *my_as,
                         uint16_t *hold, uint32_t *bgp_id,
                         Py_ssize_t *opt_start, Py_ssize_t *opt_end) nogil
cdef Py_ssize_t _bgp_cap_next(const unsigned char[:] mv, Py_ssize_t o,
                              Py_ssize_t e, unsigned char *code,
                              Py_ssize_t *vs, Py_ssize_t *ve) nogil
cdef Py_ssize_t _bgp_attr_next(const unsigned char[:] mv, Py_ssize_t o,
                               Py_ssize_t e, unsigned char *flags,
                               unsigned char *atype, Py_ssize_t *vs,
                               Py_ssize_t *ve) nogil
cdef Py_ssize_t _bgp_nlri_next(const unsigned char[:] mv, Py_ssize_t o,
                               Py_ssize_t e, bint add_path,
                               Py_ssize_t max_addr_bytes, uint32_t *path_id,
                               unsigned char *plen,
                               Py_ssize_t *addr_start) nogil
cdef int _bgp_mp_reach_hdr(const unsigned char[:] mv, Py_ssize_t o,
                           Py_ssize_t e, uint16_t *afi, unsigned char *safi,
                           Py_ssize_t *nh_start, Py_ssize_t *nh_end,
                           Py_ssize_t *nlri_start) nogil
cdef int _bgp_mp_unreach_hdr(const unsigned char[:] mv, Py_ssize_t o,
                             Py_ssize_t e, uint16_t *afi,
                             unsigned char *safi,
                             Py_ssize_t *nlri_start) nogil
cdef Py_ssize_t _bgp_aspath_seg_next(const unsigned char[:] mv, Py_ssize_t o,
                                     Py_ssize_t e, bint as4,
                                     unsigned char *seg_type,
                                     unsigned char *count,
                                     Py_ssize_t *asn_start) nogil

cdef int _decode_rip(RIP pkt, bytes owner, const unsigned char[:] mv,
                     Py_ssize_t start, Py_ssize_t end,
                     dict l7_ports) except -1
cdef int _decode_ripng(RIPng pkt, bytes owner, const unsigned char[:] mv,
                       Py_ssize_t start, Py_ssize_t end,
                       dict l7_ports) except -1
cdef int _decode_hsrp(HSRP pkt, bytes owner, const unsigned char[:] mv,
                      Py_ssize_t start, Py_ssize_t end,
                      dict l7_ports) except -1
cdef int _decode_ethernet(Ethernet pkt, bytes owner,
                          const unsigned char[:] mv,
                          Py_ssize_t start, Py_ssize_t end,
                          dict l7_ports) except -1
