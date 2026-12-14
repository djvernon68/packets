# cython: language_level=3
# Copyright (c) 2026 Riverbed Technology, Inc.
#
# This software is licensed under the terms and conditions of the MIT License
# accompanying the software ("License").  This software is distributed "AS IS"
# as set forth in the License.

"""The record encoder: NetFlow v5 (the published format), v9 (RFC 3954)
and IPFIX (RFC 7011) messages written straight from flow cache entries.

**Compiled records.** A flow record is compiled once, per export stream,
into a flat list of write operations: where each field's value is in the
cache entry, how wide it goes on the wire, and how to convert it. Key and
first-packet values are already in network byte order in the entry (see
extract.pxd), so most fields are a copy. v5 is the same machinery with a
fixed list: the record must be the built-in ``netflow-original``.

**Streams and writers.** An :class:`ExportStream` is one collector and one
observation domain: the unit RFC 7011 section 3.1 and RFC 3954 section 5.1
tie sequence numbers to. Every capture thread exporting to it has its own
:class:`Writer` (its own message buffer and template refresh), and they
share the stream's sequence number and counters. Counters are updated
atomically; a message takes its sequence number and is sent as one step
under the stream's lock (once per message, never per packet), so messages
from several threads leave in sequence order. A message that fails to
send still uses its numbers: the collector sees the gap, which is the
truth.

**Messages.** Records are added to the open message until the next one
would not fit under the stream's maximum length (from the path MTU, RFC
7011 section 10.3.3); then it is sent and another begun. Every expiry pass
ends with a flush, so no record waits longer than that. The header's
export time is the time the message was begun, which is also the time
``flowStart/EndDeltaMicroseconds`` count back from.

**Templates over UDP** (RFC 7011 section 8.4). A writer's first message is
its template set on its own, ahead of any data; the first data message
carries it again, so two copies go out before the data. After that the
templates are resent at the start of a message every ``template_timeout``
seconds and, for v9, every ``template_packets`` messages as well. A writer
with nothing to send still refreshes them at a flush.

**Options records** are built in Python by :meth:`ExportStream.send_options`:
they are sent every few minutes by the control code, not by the capture
threads, and share the stream's sequence number. Each options message
carries its options template ahead of its data.
"""

import socket
import struct
import sys

from cpython.bytes cimport PyBytes_FromStringAndSize
from libc.errno cimport EINTR, errno
from libc.stdint cimport int64_t, uint8_t, uint16_t, uint32_t, uint64_t
from libc.stdlib cimport free, malloc, realloc
from libc.string cimport memcpy, memset

from packets.nfengine.cache cimport nf_cache, nf_entry

from packets.nfengine.fields import FIELDS, FIELDS_BY_NAME, VARIABLE_LENGTH
from packets.nfengine.records import (NETFLOW_ORIGINAL, OPTIONS,
                                      TemplateIds)


cdef extern from "<sys/socket.h>" nogil:
    ctypedef unsigned int socklen_t
    struct sockaddr:
        pass
    ssize_t sendto(int, const void *, size_t, int, const sockaddr *,
                   socklen_t)


cdef extern from *:
    """
    static inline uint32_t nf_atomic_add32(uint32_t *p, uint32_t n) {
        return __atomic_fetch_add(p, n, __ATOMIC_RELAXED);
    }
    static inline void nf_atomic_add64(uint64_t *p, uint64_t n) {
        __atomic_fetch_add(p, n, __ATOMIC_RELAXED);
    }
    static inline void nf_atomic_store64(int64_t *p, int64_t v) {
        __atomic_store_n(p, v, __ATOMIC_RELAXED);
    }
    static inline void nf_atomic_first64(int64_t *p, int64_t v) {
        int64_t zero = 0;
        __atomic_compare_exchange_n(p, &zero, v, 0, __ATOMIC_RELAXED,
                                    __ATOMIC_RELAXED);
    }
    """
    uint32_t nf_atomic_add32(uint32_t *p, uint32_t n) nogil
    void nf_atomic_add64(uint64_t *p, uint64_t n) nogil
    void nf_atomic_store64(int64_t *p, int64_t v) nogil
    void nf_atomic_first64(int64_t *p, int64_t v) nogil


# RFC 7011 section 6.1.9 / the decoder's _unix_to_ntp.
cdef enum:
    _NTP_OFFSET = 2208988800

cdef enum:
    _V5_HEADER = 24
    _V9_HEADER = 20
    _IPFIX_HEADER = 16
    _V5_RECORD = 48
    _V5_MAX_RECORDS = 30        # the v5 format's own limit


# ------------------------------------------------------------ the writer

cdef inline void _put(uint8_t *out, uint64_t value,
                      uint16_t width) noexcept nogil:
    cdef int i = width
    while i > 0:
        i -= 1
        out[i] = <uint8_t>(value & 0xFF)
        value >>= 8


cdef inline uint64_t _fit(uint64_t value, uint16_t width,
                          uint8_t fit) noexcept nogil:
    cdef uint64_t top
    if width >= 8:
        return value
    top = (1ULL << (8 * width)) - 1
    if value <= top:
        return value
    return 0 if fit == NF_FIT_ZERO else top


cdef inline void _ntp(uint8_t *out, int64_t ns, bint nanoseconds) noexcept nogil:
    """An NTP timestamp, rounded the way the decoder's _unix_to_ntp rounds:
    the smallest fraction that decodes back to the same count. For
    microseconds the low 11 bits of the fraction are zero (RFC 7011
    section 6.1.9)."""
    cdef:
        int64_t seconds, sub
        uint64_t fraction
    if nanoseconds:
        seconds = ns // 1000000000
        sub = ns - seconds * 1000000000
        if sub < 0:
            seconds -= 1
            sub += 1000000000
        fraction = ((<uint64_t>sub << 32) + 999999999ULL) // 1000000000ULL
    else:
        seconds = ns // 1000000000
        sub = (ns - seconds * 1000000000) // 1000
        if sub < 0:
            seconds -= 1
            sub += 1000000
        fraction = (((<uint64_t>sub << 21) + 999999ULL) // 1000000ULL) << 11
    _put(out, <uint64_t>(seconds + _NTP_OFFSET), 4)
    _put(out + 4, fraction, 4)


cdef inline int64_t _floor_div(int64_t a, int64_t b) noexcept nogil:
    cdef int64_t q = a // b
    if (a % b != 0) and ((a < 0) != (b < 0)):
        q -= 1
    return q


cdef void _write_record(nf_writer *w, nf_entry *e, uint8_t reason,
                        int64_t export_time, uint8_t *out) noexcept nogil:
    cdef:
        uint16_t k, i, drop
        nf_wop *op
        const uint8_t *base = <const uint8_t *>e
        const uint8_t *src
        uint64_t value
        int64_t stamp, uptime
        bint over
    uptime = (w.stream.uptime_base if w.stream.has_uptime_base
              else w.cache.ts_origin)
    for k in range(w.n_ops):
        op = &w.ops[k]
        if op.kind == NF_OP_COPY:
            src = base + op.src
            drop = op.aux - op.width
            over = 0
            for i in range(drop):
                if src[i]:
                    over = 1
            if over and op.fit != NF_FIT_LOW:
                memset(out, 0 if op.fit == NF_FIT_ZERO else 0xFF, op.width)
            else:
                memcpy(out, src + drop, op.width)
        elif op.kind == NF_OP_UINT:
            if op.aux == 1:
                value = base[op.src]
            elif op.aux == 4:
                value = (<const uint32_t *>(base + op.src))[0]
            else:
                value = (<const uint64_t *>(base + op.src))[0]
            _put(out, _fit(value, op.width, op.fit), op.width)
        elif op.kind == NF_OP_ZERO:
            memset(out, 0, op.width)
        elif op.kind == NF_OP_REASON:
            out[0] = reason
        elif op.kind == NF_OP_CONST:
            memcpy(out, w.consts + op.src, op.width)
        elif op.kind == NF_OP_V5_DPORT:
            if base[op.aux2] == 1:              # ICMP
                memcpy(out, base + op.aux, 2)
            else:
                memcpy(out, base + op.src, 2)
        else:
            stamp = (<const int64_t *>(base + op.src))[0]
            if op.kind == NF_OP_SYSUPTIME:
                # Wraps after 49.7 days, as sysUpTime itself does.
                _put(out, <uint64_t><uint32_t>_floor_div(stamp - uptime,
                                                         1000000), 4)
            elif op.kind == NF_OP_SECONDS:
                _put(out, <uint64_t>_floor_div(stamp, 1000000000), 4)
            elif op.kind == NF_OP_MILLISECONDS:
                _put(out, <uint64_t>_floor_div(stamp, 1000000), 8)
            elif op.kind == NF_OP_NTP_US:
                _ntp(out, stamp, 0)
            elif op.kind == NF_OP_NTP_NS:
                _ntp(out, stamp, 1)
            elif op.kind == NF_OP_DELTA_US:
                # RFC 5102 flowStart/EndDeltaMicroseconds: the time before
                # the export time in the message header, which is whole
                # seconds. A packet in that same second would be negative,
                # and is sent as 0.
                value = 0
                stamp = (_floor_div(export_time, 1000000000) * 1000000 -
                         _floor_div(stamp, 1000))
                if stamp > 0:
                    value = <uint64_t>stamp
                _put(out, _fit(value, 4, NF_FIT_SATURATE), 4)
        out += op.width


cdef inline uint32_t _header_length(uint8_t version) noexcept nogil:
    if version == 5:
        return _V5_HEADER
    if version == 9:
        return _V9_HEADER
    return _IPFIX_HEADER


cdef inline bint _templates_due(nf_writer *w, int64_t t) noexcept nogil:
    if w.stream.version == 5:
        return 0
    if t - w.template_sent >= w.template_timeout:
        return 1
    return (w.stream.version == 9 and w.template_packets != 0 and
            w.messages_since_template >= w.template_packets)


cdef void _begin(nf_writer *w, int64_t t, bint templates) noexcept nogil:
    w.length = _header_length(w.stream.version)
    w.set_start = 0
    w.data_records = 0
    w.all_records = 0
    w.pending_packets = 0
    w.pending_octets = 0
    w.pending_time = t
    if templates:
        memcpy(w.buf + w.length, w.templates, w.templates_length)
        w.length += w.templates_length
        w.all_records += w.template_count
        w.template_sent = t
        w.messages_since_template = 0


cdef void _close_set(nf_writer *w) noexcept nogil:
    if not w.set_start:
        return
    if w.stream.version == 9:
        # RFC 3954 section 5.3: pad the FlowSet to a 4-byte boundary with
        # zeros; the length includes the padding.
        while (w.length - w.set_start) & 3:
            w.buf[w.length] = 0
            w.length += 1
    _put(w.buf + w.set_start + 2, w.length - w.set_start, 2)
    w.set_start = 0


cdef int _claim_send(nf_stream *s, uint8_t *message, uint32_t length,
                     uint32_t seq_at, uint32_t count) noexcept nogil:
    """Give a finished message its sequence number (at ``seq_at``) and
    send it, as one step under the stream's lock, so that messages from
    several threads leave in sequence order. Collectors count a message
    that arrives behind a later number as a sequence error."""
    cdef int rc
    pthread_mutex_lock(&s.lock)
    _put(message + seq_at, nf_atomic_add32(&s.sequence, count), 4)
    rc = s.send(s.send_ctx, message, length)
    pthread_mutex_unlock(&s.lock)
    return rc


cdef void _finish(nf_writer *w) noexcept nogil:
    cdef:
        nf_stream *s = w.stream
        uint8_t *h = w.buf
        int64_t t = w.pending_time
        int64_t uptime
        uint32_t seq_at, count
    _close_set(w)
    uptime = s.uptime_base if s.has_uptime_base else w.cache.ts_origin
    if s.version == 5:
        seq_at, count = 16, w.data_records
        _put(h, 5, 2)
        _put(h + 2, w.data_records, 2)
        _put(h + 4, <uint32_t>_floor_div(t - uptime, 1000000), 4)
        _put(h + 8, <uint64_t>_floor_div(t, 1000000000), 4)
        _put(h + 12, <uint64_t>(t - _floor_div(t, 1000000000) * 1000000000),
             4)
        h[20] = s.engine_type
        h[21] = s.engine_id
        _put(h + 22, 0, 2)                      # no sampling
    elif s.version == 9:
        seq_at, count = 12, 1
        _put(h, 9, 2)
        _put(h + 2, w.all_records, 2)
        _put(h + 4, <uint32_t>_floor_div(t - uptime, 1000000), 4)
        _put(h + 8, <uint64_t>_floor_div(t, 1000000000), 4)
        _put(h + 16, s.domain_id, 4)
    else:
        seq_at, count = 8, w.data_records
        _put(h, 10, 2)
        _put(h + 2, w.length, 2)
        _put(h + 4, <uint64_t>_floor_div(t, 1000000000), 4)
        _put(h + 12, s.domain_id, 4)
    if _claim_send(s, w.buf, w.length, seq_at, count) == 0:
        nf_atomic_add64(&s.messages, 1)
        nf_atomic_add64(&s.records, w.data_records)
        nf_atomic_add64(&s.octets, w.length)
        w.messages += 1
        w.records += w.data_records
        w.octets += w.length
    elif w.data_records:
        nf_atomic_add64(&s.not_sent_flows, w.data_records)
        nf_atomic_add64(&s.not_sent_packets, w.pending_packets)
        nf_atomic_add64(&s.not_sent_octets, w.pending_octets)
        nf_atomic_first64(&s.first_drop, t)
        nf_atomic_store64(&s.last_drop, t)
    w.messages_since_template += 1
    w.length = 0


cdef inline void _start(nf_writer *w, int64_t t) noexcept nogil:
    """A writer's first message: its templates, on their own. They are
    then due again, so the first data message carries a second copy."""
    w.started = 1
    if w.stream.version != 5:
        _begin(w, t, 1)
        _finish(w)
        w.template_sent = t - w.template_timeout


cdef void nf_writer_add(nf_writer *w, nf_entry *e, uint8_t reason,
                        int64_t export_time) noexcept nogil:
    """Add one flow's record to the writer's open message, sending the
    message first if the record would not fit."""
    cdef:
        uint32_t need = w.record_length
        uint32_t extra
        uint32_t limit = w.stream.max_length
        uint32_t v5_max
    if not w.started:
        _start(w, export_time)
    if w.length == 0:
        _begin(w, export_time, _templates_due(w, export_time))
    if w.stream.version == 5:
        v5_max = (limit - _V5_HEADER) // _V5_RECORD
        if v5_max > _V5_MAX_RECORDS:
            v5_max = _V5_MAX_RECORDS
        if w.data_records >= v5_max:
            _finish(w)
            _begin(w, export_time, 0)
    else:
        extra = 0 if w.set_start else 4
        if w.stream.version == 9:
            extra += 3                          # worst-case padding
        if w.length + extra + need > limit:
            _finish(w)
            _begin(w, export_time, _templates_due(w, export_time))
        if not w.set_start:
            w.set_start = w.length
            _put(w.buf + w.length, w.template_id, 2)
            w.length += 4
    _write_record(w, e, reason, w.pending_time, w.buf + w.length)
    w.length += need
    w.data_records += 1
    w.all_records += 1
    w.pending_packets += e.packets
    w.pending_octets += e.octets


cdef void nf_writer_flush(nf_writer *w, int64_t export_time) noexcept nogil:
    """Send the open message, if any; otherwise refresh the templates if
    they are due. Called at the end of every expiry pass."""
    if not w.started:
        _start(w, export_time)
    elif w.length:
        _finish(w)
    elif _templates_due(w, export_time):
        _begin(w, export_time, 1)
        _finish(w)


# ------------------------------------------------- collecting the messages

cdef int _keep(void *ctx, const uint8_t *data, uint32_t length) noexcept nogil:
    cdef:
        nf_outbox *box = <nf_outbox *>ctx
        size_t need = box.length + 4 + length
        size_t grow
        uint8_t *buf
    if box.fail_next:
        box.fail_next -= 1
        return -1
    if need > box.capacity:
        grow = box.capacity * 2 if box.capacity else 65536
        while grow < need:
            grow *= 2
        buf = <uint8_t *>realloc(box.buf, grow)
        if buf == NULL:
            box.lost += 1
            return -1
        box.buf = buf
        box.capacity = grow
    memcpy(box.buf + box.length, &length, 4)
    memcpy(box.buf + box.length + 4, data, length)
    box.length = need
    return 0


# ------------------------------------------------------------- over UDP

cdef int _udp_send(void *ctx, const uint8_t *data,
                   uint32_t length) noexcept nogil:
    cdef:
        nf_udp *u = <nf_udp *>ctx
        ssize_t rc
    while True:
        rc = sendto(u.fd, data, length, 0, <const sockaddr *>u.addr,
                    u.addrlen)
        if rc == <ssize_t>length:
            return 0
        if rc < 0 and errno == EINTR:
            continue
        nf_atomic_add64(&u.errors, 1)
        u.last_errno = errno if rc < 0 else 0
        return -1


def _sockaddr(family, address, port):
    """The raw struct sockaddr_in / sockaddr_in6 for sendto()."""
    packed = socket.inet_pton(family, address)
    if family == socket.AF_INET:
        tail = struct.pack('!H', port) + packed + b'\x00' * 8
        size = 16
    else:
        tail = struct.pack('!HI', port, 0) + packed + struct.pack('=I', 0)
        size = 28
    if sys.platform == 'darwin':
        head = struct.pack('BB', size, family)      # BSD: sin_len first
    else:
        head = struct.pack('=H', family)
    return head + tail


def _resolve(destination):
    host, port = destination
    if not 0 < int(port) < 65536:
        raise ValueError('bad collector port %r' % (port,))
    infos = socket.getaddrinfo(host, int(port), 0, socket.SOCK_DGRAM,
                               socket.IPPROTO_UDP)
    if not infos:
        raise ValueError('cannot resolve collector %r' % (host,))
    family, _, _, _, sockaddr = infos[0]
    return family, sockaddr[0], int(port)


# --------------------------------------------------------------- Python

def _int_bytes(value, width):
    return int(value).to_bytes(width, 'big')


def _template_set(version, options, body):
    """A template set (IPFIX 2, options 3) or FlowSet (v9 0, options 1)
    around one template record. v9 pads it to 4 bytes with zeros, and its
    length includes the padding (RFC 3954 sections 5.2 and 6.1)."""
    if version == 9:
        set_id = 1 if options else 0
        body += b'\x00' * (-(4 + len(body)) % 4)
    else:
        set_id = 3 if options else 2
    return struct.pack('!HH', set_id, 4 + len(body)) + body


def _source_for(family, address, port):
    """The local address the kernel would send to the collector from."""
    probe = socket.socket(family, socket.SOCK_DGRAM)
    try:
        probe.connect((address, port))
        return probe.getsockname()[0]
    except OSError:
        return None
    finally:
        probe.close()


cdef class ExportStream:
    """One collector and one observation domain.

    :param version: 5, 9 or 10 (IPFIX).
    :param domain_id: the observation domain: v9's source ID, IPFIX's
        observation domain ID.
    :param mtu: the path MTU to the collector. Messages are kept to it
        less the IP and UDP headers (RFC 7011 section 10.3.3).
    :param ipv6: the collector is reached over IPv6 (a 40-byte IP header).
    :param template_timeout: seconds between template refreshes.
    :param template_packets: v9 only: also refresh the templates every
        this many messages (0: by time only).
    :param uptime_base: ns since the Unix epoch that v9 and v5 sysUpTime
        count from: the engine's start. By default each cache's first
        packet.
    :param exporting_process_id: for ``exportingProcessId`` (144).
    :param exporter_address: the address the messages are sent from, for
        ``exporterIPv4Address`` / ``exporterIPv6Address`` (130/131).
    :param engine_type, engine_id: the v5 header's.
    :param template_ids: a saved layout -> ID mapping (see
        ``records.TemplateIds``).
    :param destination: the collector, as ``(address, port)``. Messages
        are then sent over UDP, from one socket shared by every writer;
        ``ipv6`` follows the address family, and ``exporter_address`` is
        found from the route to the collector unless given. Without one,
        messages are kept for :meth:`take`.
    :param source: the local address to send from (optional).
    :param send_buffer: the socket's send buffer, bytes (the kernel may
        cap it at ``net.core.wmem_max``).
    """
    def __cinit__(self):
        memset(&self.s, 0, sizeof(nf_stream))
        pthread_mutex_init(&self.s.lock, NULL)
        memset(&self.box, 0, sizeof(nf_outbox))
        memset(&self.udp, 0, sizeof(nf_udp))
        self.udp.fd = -1

    def __init__(self, int version=10, *, domain_id=0, int mtu=1500,
                 bint ipv6=False, double template_timeout=600,
                 int template_packets=20, uptime_base=None,
                 exporting_process_id=None, exporter_address=None,
                 int engine_type=0, int engine_id=0, template_ids=None,
                 destination=None, source=None, int send_buffer=4 << 20):
        if version not in (5, 9, 10):
            raise ValueError('version must be 5, 9 or 10')
        if not 0 <= domain_id <= 0xFFFFFFFF:
            raise ValueError('domain_id must fit in 32 bits')
        if template_timeout <= 0 or template_packets < 0:
            raise ValueError('bad template refresh settings')
        if not 0 <= engine_type <= 255 or not 0 <= engine_id <= 255:
            raise ValueError('engine_type and engine_id are one byte each')
        if destination is not None:
            family, address, port = _resolve(destination)
            ipv6 = family == socket.AF_INET6
            if exporter_address is None:
                exporter_address = source or _source_for(family, address,
                                                         port)
        limit = mtu - (40 if ipv6 else 20) - 8
        if limit < 256 or limit > 65535:
            raise ValueError('mtu %d is out of range' % mtu)
        if exporter_address is not None:
            socket.inet_pton(socket.AF_INET6 if ':' in exporter_address
                             else socket.AF_INET, exporter_address)
        self.version = version
        self.domain_id = domain_id
        self.exporting_process_id = exporting_process_id
        self.exporter_address = exporter_address
        self.template_timeout = template_timeout
        self.template_packets = template_packets if version == 9 else 0
        self.ids = TemplateIds(template_ids)
        self.s.version = version
        self.s.domain_id = domain_id
        self.s.engine_type = engine_type
        self.s.engine_id = engine_id
        self.s.max_length = limit
        if uptime_base is not None:
            self.s.uptime_base = uptime_base
            self.s.has_uptime_base = 1
        self.s.send = _keep
        self.s.send_ctx = &self.box
        self.destination = None
        if destination is not None:
            sock = socket.socket(family, socket.SOCK_DGRAM)
            try:
                if source is not None:
                    sock.bind((source, 0))
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF,
                                send_buffer)
            except BaseException:
                sock.close()
                raise
            raw = _sockaddr(family, address, port)
            self._sock = sock
            self.udp.fd = sock.fileno()
            memcpy(self.udp.addr, <char *>raw, len(raw))
            self.udp.addrlen = len(raw)
            self.destination = (address, port)
            self.s.send = _udp_send
            self.s.send_ctx = &self.udp

    def __dealloc__(self):
        pthread_mutex_destroy(&self.s.lock)
        free(self.box.buf)
        if self._sock is not None:
            self._sock.close()

    def close(self):
        """Close the UDP socket. Only once no writer will send again."""
        if self._sock is not None:
            self.s.send = _keep
            self.s.send_ctx = &self.box
            self.box.fail_next = 0xFFFFFFFF     # nothing is kept either
            self._sock.close()
            self._sock = None
            self.udp.fd = -1

    def set_uptime_base(self, int64_t uptime_base):
        """Set the sysUpTime origin (ns since the epoch) if it was not
        given: the live engine's start. Only before anything is sent."""
        if self.s.has_uptime_base:
            return False
        if self.s.messages or self.s.not_sent_flows:
            raise ValueError('the stream has already sent messages')
        self.s.uptime_base = uptime_base
        self.s.has_uptime_base = 1
        return True

    @property
    def max_length(self):
        return self.s.max_length

    @property
    def stats(self):
        """The stream's counters: messages, data records and octets sent
        (40-42), and what could not be sent (166-168, with the times of the
        first and last failure in ns, or None)."""
        return {
            'sequence': self.s.sequence,
            'messages': self.s.messages, 'records': self.s.records,
            'octets': self.s.octets,
            'not_sent_flows': self.s.not_sent_flows,
            'not_sent_packets': self.s.not_sent_packets,
            'not_sent_octets': self.s.not_sent_octets,
            'first_drop': self.s.first_drop or None,
            'last_drop': self.s.last_drop or None,
            'send_errors': self.udp.errors,
            'last_errno': self.udp.last_errno,
        }

    def take(self):
        """The messages sent so far, oldest first; forgets them."""
        cdef:
            size_t at = 0
            uint32_t length
        out = []
        while at < self.box.length:
            memcpy(&length, self.box.buf + at, 4)
            out.append(PyBytes_FromStringAndSize(
                <char *>self.box.buf + at + 4, length))
            at += 4 + length
        self.box.length = 0
        return out

    def _fail_next(self, int count):
        """Tests: make the next ``count`` sends fail."""
        self.box.fail_next = count

    # ------------------------------------------------------- options

    def send_options(self, kind, rows, int64_t export_time):
        """Send one options record per row (RFC 7011 section 4, RFC 3954
        section 6), with its options template ahead of it in the same
        message. ``rows`` are dicts keyed as in ``records.OPTIONS``; a key
        listed there as optional may be absent (not measured), and the
        field is then left out of that row's template. Returns the number
        of messages sent."""
        layouts = OPTIONS.get(kind)
        if layouts is None:
            raise ValueError('unknown options record %r' % (kind,))
        if self.version not in layouts:
            raise ValueError('%s cannot be sent in NetFlow v%d' %
                             (kind, self.version))
        scope, fields, optional = layouts[self.version]
        groups = {}
        for row in rows:
            present = tuple(f for f in scope + fields
                            if f[0] not in optional or row.get(f[0])
                            is not None)
            groups.setdefault(present, []).append(row)
        sent = 0
        for present, group in groups.items():
            scope_n = sum(1 for f in present if f in scope)
            template = self._options_template(present, scope_n)
            records = [self._options_record(present, row) for row in group]
            sent += self._send_options(template, records, export_time)
        return sent

    def _options_template(self, present, int scope_n):
        layout = [(0, element, length) for _, element, length in present]
        template_id = self.ids.get(layout, scope_n, True)
        body = bytearray()
        if self.version == 9:
            scope_len = 4 * scope_n
            body += struct.pack('!HHH', template_id, scope_len,
                                4 * (len(present) - scope_n))
        else:
            body += struct.pack('!HHH', template_id, len(present), scope_n)
        for _, element, length in present:
            body += struct.pack('!HH', element, length)
        return template_id, bytes(body)

    def _options_record(self, present, row):
        out = bytearray()
        for key, element, length in present:
            value = row.get(key)
            if key == 'system':
                value = self.domain_id if value is None else value
            elif key == 'observationDomainId' and value is None:
                value = self.domain_id
            if value is None:
                raise ValueError('options row has no %s' % key)
            if isinstance(value, str):
                data = value.encode('utf-8')
                if length == VARIABLE_LENGTH:
                    # RFC 7011 section 7: a one-byte length below 255,
                    # else 255 and two bytes.
                    if len(data) < 255:
                        out += bytes([len(data)]) + data
                    else:
                        out += b'\xff' + struct.pack('!H', len(data)) + data
                else:
                    out += data[:length].ljust(length, b'\x00')
            else:
                if element == 323 and isinstance(value, int):
                    value = value // 1000000        # ns -> ms
                out += _int_bytes(value, length)
        return bytes(out)

    def _send_options(self, template, records, int64_t export_time):
        cdef:
            bytearray message
            uint8_t *raw
            uint32_t length_, count, seq_at
            int64_t uptime
            int rc
        template_id, body = template
        tset = _template_set(self.version, True, body)
        header = _IPFIX_HEADER if self.version == 10 else _V9_HEADER
        sent = 0
        i = 0
        while i < len(records):
            # As many records as fit after the template.
            room = self.s.max_length - header - len(tset) - 4 - 3
            chunk = []
            used = 0
            while i < len(records) and used + len(records[i]) <= room:
                used += len(records[i])
                chunk.append(records[i])
                i += 1
            if not chunk:
                raise ValueError('an options record is too long for the '
                                 'message size')
            dset = struct.pack('!HH', template_id, 0) + b''.join(chunk)
            if self.version == 9:
                dset += b'\x00' * (-len(dset) % 4)
            dset = dset[:2] + struct.pack('!H', len(dset)) + dset[4:]
            length = header + len(tset) + len(dset)
            secs = export_time // 1000000000
            # The sequence number is filled in by _claim_send.
            if self.version == 9:
                uptime = (self.s.uptime_base if self.s.has_uptime_base
                          else export_time)
                head = struct.pack('!HHIIII', 9, 1 + len(chunk),
                                   ((export_time - uptime) // 1000000) &
                                   0xFFFFFFFF, secs, 0, self.domain_id)
                seq_at, count = 12, 1
            else:
                head = struct.pack('!HHIII', 10, length, secs, 0,
                                   self.domain_id)
                seq_at, count = 8, len(chunk)
            message = bytearray(head + tset + dset)
            raw = <uint8_t *><char *>message
            length_ = len(message)
            with nogil:
                rc = _claim_send(&self.s, raw, length_, seq_at, count)
            if rc == 0:
                nf_atomic_add64(&self.s.messages, 1)
                nf_atomic_add64(&self.s.records, len(chunk))
                nf_atomic_add64(&self.s.octets, len(message))
                sent += 1
            else:
                nf_atomic_add64(&self.s.not_sent_flows, len(chunk))
                nf_atomic_first64(&self.s.first_drop, export_time)
                nf_atomic_store64(&self.s.last_drop, export_time)
        return sent


# Fields the stream supplies, the same in every record.
_STREAM_CONSTANTS = (144, 149, 130, 131)


cdef class Writer:
    """One cache's encoder for one export stream. Made by FlowCache."""

    def __cinit__(self):
        memset(&self.w, 0, sizeof(nf_writer))

    def __dealloc__(self):
        free(self.w.buf)

    cdef int setup(self, ExportStream stream, nf_cache *c, list fields,
                   dict at, dict entry_at, set keys,
                   object observation_point) except -1:
        """Compile the record. ``fields`` is the record in order, as
        (FieldSpec, length); ``at`` maps key and first-packet element IDs
        to their offset in the entry, and ``entry_at`` names the entry
        header's offsets."""
        cdef:
            nf_writer *w = &self.w
            list ops = []
            bytearray consts = bytearray()
        self.stream = stream
        w.stream = &stream.s
        w.cache = c
        if stream.version == 5:
            self._v5_ops(ops, fields, at, entry_at)
            layout = ()
        else:
            for spec, length in fields:
                ops.append(self._op(spec, length, at, entry_at, consts,
                                    stream, observation_point))
            layout = tuple((0, spec.element_id, length)
                           for spec, length in fields)
        if len(ops) > NF_MAX_OPS:
            raise ValueError('a record has at most %d fields' % NF_MAX_OPS)
        record_length = 0
        for index, op in enumerate(ops):
            w.ops[index] = op
            record_length += op['width']
        w.n_ops = len(ops)
        w.record_length = record_length
        self._consts = bytes(consts)
        w.consts = <const uint8_t *><char *>self._consts
        self.layout = layout
        self.keys = keys
        if stream.version == 5:
            self.template_id = 0
            self._templates = b''
        else:
            self.template_id = stream.ids.get(layout)
            body = struct.pack('!HH', self.template_id, len(layout))
            for _, element, length in layout:
                body += struct.pack('!HH', element, length)
            self._templates = _template_set(stream.version, False, body)
        w.template_id = self.template_id
        w.templates = <const uint8_t *><char *>self._templates
        w.templates_length = len(self._templates)
        w.template_count = 1 if self._templates else 0
        w.template_timeout = <int64_t>(stream.template_timeout * 1e9)
        w.template_packets = stream.template_packets
        smallest = (_header_length(stream.version) + len(self._templates) +
                    4 + 3 + record_length)
        if smallest > stream.s.max_length:
            raise ValueError('a %d-byte record and its template do not fit '
                             'in a %d-byte message' %
                             (record_length, stream.s.max_length))
        w.buf = <uint8_t *>malloc(stream.s.max_length)
        if w.buf == NULL:
            raise MemoryError()
        return 0

    def _op(self, spec, length, at, entry_at, consts, stream,
            observation_point):
        eid = spec.element_id
        op = {'kind': NF_OP_ZERO, 'fit': NF_FIT_SATURATE, 'width': length,
              'src': 0, 'aux': 0, 'aux2': 0}
        timed = {22: (NF_OP_SYSUPTIME, 'ts_first'),
                 21: (NF_OP_SYSUPTIME, 'ts_last'),
                 150: (NF_OP_SECONDS, 'ts_first'),
                 151: (NF_OP_SECONDS, 'ts_last'),
                 152: (NF_OP_MILLISECONDS, 'ts_first'),
                 153: (NF_OP_MILLISECONDS, 'ts_last'),
                 154: (NF_OP_NTP_US, 'ts_first'),
                 155: (NF_OP_NTP_US, 'ts_last'),
                 156: (NF_OP_NTP_NS, 'ts_first'),
                 157: (NF_OP_NTP_NS, 'ts_last'),
                 158: (NF_OP_DELTA_US, 'ts_first'),
                 159: (NF_OP_DELTA_US, 'ts_last')}
        native = {1: ('octets', 8), 2: ('packets', 8),
                  85: ('octets_total', 8), 86: ('packets_total', 8),
                  25: ('len_min', 8), 26: ('len_max', 8),
                  52: ('ttl_min', 1), 53: ('ttl_max', 1),
                  148: ('flow_id', 8), 61: ('direction', 1),
                  10: ('if_in', 4), 14: ('if_out', 4)}
        if eid in at:
            op.update(kind=NF_OP_COPY, src=at[eid],
                      aux=spec.default_length)
        elif eid in native:
            name, size = native[eid]
            op.update(kind=NF_OP_UINT, src=entry_at[name], aux=size)
            if eid in (10, 14):
                op['fit'] = NF_FIT_ZERO
        elif eid == 6:
            # IANA 6: sent in one byte, it is the low-order byte.
            op.update(kind=NF_OP_COPY, src=entry_at['tcp_flags'], aux=2,
                      fit=NF_FIT_LOW)
        elif eid == 136:
            op['kind'] = NF_OP_REASON
        elif eid in timed:
            kind, name = timed[eid]
            op.update(kind=kind, src=entry_at[name])
        else:
            if eid == 3:
                value = 1                   # no aggregation: one flow
            elif eid == 138:
                value = observation_point
            elif eid == 149:
                value = stream.domain_id
            elif eid == 144:
                value = stream.exporting_process_id
            elif eid in (130, 131):
                address = stream.exporter_address
                family = socket.AF_INET if eid == 130 else socket.AF_INET6
                try:
                    value = socket.inet_pton(family, address or '')
                except OSError:
                    value = None
            else:
                raise ValueError('%s cannot be exported' % spec.name)
            if value is None:
                raise ValueError('%s has no value: configure it on the %s'
                                 % (spec.name, 'cache' if eid == 138
                                    else 'export stream'))
            if isinstance(value, int):
                value = _int_bytes(value, length)
            op.update(kind=NF_OP_CONST, src=len(consts))
            consts += value
        return op

    def _v5_ops(self, ops, fields, at, entry_at):
        given = tuple((spec.name, length) for spec, length in fields)
        match, collect = NETFLOW_ORIGINAL
        want = tuple((name, FIELDS_BY_NAME[name].default_length)
                     for name in match)
        want += tuple((item[0], item[1]) if isinstance(item, tuple)
                      else (item, FIELDS_BY_NAME[item].default_length)
                      for item in collect)
        if given != want:
            raise ValueError('NetFlow v5 needs the netflow-original record')

        def op(kind, width, src=0, aux=0, aux2=0, fit=NF_FIT_SATURATE):
            ops.append({'kind': kind, 'fit': fit, 'width': width,
                        'src': src, 'aux': aux, 'aux2': aux2})
        # The v5 record, 48 bytes.
        op(NF_OP_COPY, 4, at[8], 4)                 # srcaddr
        op(NF_OP_COPY, 4, at[12], 4)                # dstaddr
        op(NF_OP_ZERO, 4)                           # nexthop
        op(NF_OP_UINT, 2, entry_at['if_in'], 4, fit=NF_FIT_ZERO)   # input
        op(NF_OP_UINT, 2, entry_at['if_out'], 4, fit=NF_FIT_ZERO)  # output
        op(NF_OP_UINT, 4, entry_at['packets'], 8)   # dPkts
        op(NF_OP_UINT, 4, entry_at['octets'], 8)    # dOctets
        op(NF_OP_SYSUPTIME, 4, entry_at['ts_first'])    # First
        op(NF_OP_SYSUPTIME, 4, entry_at['ts_last'])     # Last
        op(NF_OP_COPY, 2, at[7], 2)                 # srcport
        op(NF_OP_V5_DPORT, 2, at[11], at[32], at[4])    # dstport
        op(NF_OP_ZERO, 1)                           # pad1
        op(NF_OP_COPY, 1, entry_at['tcp_flags'], 2,
           fit=NF_FIT_LOW)                          # tcp_flags
        op(NF_OP_COPY, 1, at[4], 1)                 # prot
        op(NF_OP_COPY, 1, at[5], 1)                 # tos
        op(NF_OP_ZERO, 4)                           # src_as, dst_as
        op(NF_OP_ZERO, 2)                           # src_mask, dst_mask
        op(NF_OP_ZERO, 2)                           # pad2

    @property
    def stats(self):
        """This writer's messages, data records and octets sent."""
        return {'messages': self.w.messages, 'records': self.w.records,
                'octets': self.w.octets}

    def flow_keys(self):
        """The flow-keys options row for this writer's template (RFC 7011
        section 4.4): bit n-1 of flowKeyIndicator is set when the n-th
        field is a key field. IPFIX only."""
        bits = 0
        for index, (_, element, _) in enumerate(self.layout[:64]):
            if element in self.keys:
                bits |= 1 << index
        return {'templateId': self.template_id, 'flowKeyIndicator': bits}

    def flush(self, int64_t export_time):
        nf_writer_flush(&self.w, export_time)


def entry_offsets():
    """Offsets of the entry header's fields, for compiling records."""
    cdef nf_entry e
    cdef size_t base = <size_t>&e
    return {
        'octets': <size_t>&e.octets - base,
        'packets': <size_t>&e.packets - base,
        'octets_total': <size_t>&e.octets_total - base,
        'packets_total': <size_t>&e.packets_total - base,
        'len_min': <size_t>&e.len_min - base,
        'len_max': <size_t>&e.len_max - base,
        'ttl_min': <size_t>&e.ttl_min - base,
        'ttl_max': <size_t>&e.ttl_max - base,
        'tcp_flags': <size_t>&e.tcp_flags[0] - base,
        'ts_first': <size_t>&e.ts_first - base,
        'ts_last': <size_t>&e.ts_last - base,
        'flow_id': <size_t>&e.flow_id - base,
        'direction': <size_t>&e.direction - base,
        'if_in': <size_t>&e.if_in - base,
        'if_out': <size_t>&e.if_out - base,
    }
