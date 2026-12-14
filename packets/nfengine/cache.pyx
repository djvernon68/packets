# cython: language_level=3
# Copyright (c) 2026 Riverbed Technology, Inc.
#
# This software is licensed under the terms and conditions of the MIT License
# accompanying the software ("License").  This software is distributed "AS IS"
# as set forth in the License.

"""The flow cache, and an offline driver that runs it over pcap files.

**Layout.** Every entry lives in one slab allocated when the cache is made,
``capacity`` entries of ``entry_size`` bytes: an ``nf_entry`` header, the
flow key, then the first-packet values the record collects. Nothing is
allocated per flow. The key is built from the record's ``match`` fields
only, by copying each one's bytes out of the ``nf_pkt`` (see extract.pxd),
so a record without ports gives coarser flows, as it should. The
first-packet area is filled the same way when a record opens. Both hold
network byte order, so the encoder can copy them to the wire as they are.

**Lookup.** An open-addressing table of 64-bit slots, at least twice the
capacity and a power of two, probed linearly. A slot holds the key's 32-bit
hash beside the entry index, so a probe that misses never touches the
slab. Deletion shifts the run back rather than leaving tombstones. The
hash is seeded per cache from ``os.urandom``, so the slot a flow lands in
cannot be chosen from outside by crafting packets.

**Expiry without scanning.** Three intrusive lists, each kept in clock
order by appending at the tail:

- the idle list, by last packet: an entry moves to the tail on each packet,
  so the head is always the longest idle;
- the active list, by record start: a record is appended when it opens;
- the end list, by when FIN or RST was seen: an entry moves here from the
  idle list and is exported once the end delay has passed, so the last ACK
  of a close lands in the same record.

An expiry pass pops expired entries off the three heads and stops at the
first that is not, so its cost is the number of records it exports. When
the cache is full, a new flow takes the longest-idle entry, which is
exported first with flowEndReason 5.

**Active timeout.** The record is exported (flowEndReason 2) and the flow
stays in the cache with an empty record. The next packet opens a new one,
with its own start time and first-packet values. Totals (85/86) carry on
across these splits and restart only when the entry is freed. A flow that
gets no packet after the split is freed silently at its idle timeout.

**Counter widths.** A record can send a counter in fewer bytes than its
default (RFC 7011 section 6.2). Before a packet would take a counter past
the largest value its width holds, the record is split there with
flowEndReason 4 (forced end), so a wrapped value is never exported.

**Clock.** Expiry runs on a clock passed in with every packet: monotonic
time for a live capture, packet time for a file, so that a file read at
full speed still reaches its timeouts and a run is deterministic. The
cache never lets the clock go backwards. Record times are the packets'
own timestamps.

Everything on the packet path is C without the GIL. ``FlowCache`` is the
Python face, for configuring a cache and for tests; the capture threads
will use the C functions directly.
"""

import os

from cpython.bytes cimport PyBytes_FromStringAndSize
from libc.stdint cimport int64_t, uint8_t, uint16_t, uint32_t, uint64_t
from libc.stdlib cimport calloc, free, realloc
from libc.string cimport memcmp, memcpy, memset
from posix.time cimport timeval

from packets.nfengine.export cimport (
    ExportStream, Writer, nf_writer, nf_writer_add, nf_writer_flush)
from packets.nfengine.extract cimport (
    NF_IPV4, NF_IPV6, NF_MALFORMED, NF_NOT_IP, NF_ST_FRAGMENT,
    NF_ST_NO_TRANSPORT, NF_TRUNCATED, nf_extract_ether, nf_extract_ip,
    nf_extract_nflog, nf_pkt)

from packets.nfengine.extract import (
    LINKTYPE_ETHERNET, LINKTYPE_IPV4, LINKTYPE_IPV6, LINKTYPE_NFLOG,
    LINKTYPE_RAW, LINKTYPE_RAW_IANA, PACKET_FIELDS)
from packets.nfengine.fields import (
    COLLECT, FIELDS_BY_NAME, MATCH, Group, Rule)


cdef extern from "<pcap.h>" nogil:
    ctypedef struct pcap_t:
        pass
    struct pcap_pkthdr:
        timeval ts
        unsigned int caplen
        unsigned int len
    struct bpf_program:
        pass
    ctypedef void (*pcap_handler)(unsigned char *, const pcap_pkthdr *,
                                  const unsigned char *)
    pcap_t *pcap_open_offline_with_tstamp_precision(const char *,
                                                    unsigned int, char *)
    int pcap_datalink(pcap_t *)
    int pcap_dispatch(pcap_t *, int, pcap_handler, unsigned char *)
    int pcap_compile(pcap_t *, bpf_program *, const char *, int,
                     unsigned int)
    int pcap_setfilter(pcap_t *, bpf_program *)
    void pcap_freecode(bpf_program *)
    char *pcap_geterr(pcap_t *)
    void pcap_close(pcap_t *)
    int PCAP_ERRBUF_SIZE
    int PCAP_TSTAMP_PRECISION_NANO
    unsigned int PCAP_NETMASK_UNKNOWN


END_IDLE = NF_END_IDLE
END_ACTIVE = NF_END_ACTIVE
END_OF_FLOW = NF_END_OF_FLOW
END_FORCED = NF_END_FORCED
END_RESOURCES = NF_END_RESOURCES

_U64_MAX = 0xFFFFFFFFFFFFFFFF


cdef extern from *:
    """
    static inline uint64_t nf_atomic_next(uint64_t *p) {
        return __atomic_fetch_add(p, 1, __ATOMIC_RELAXED);
    }
    """
    uint64_t _atomic_next "nf_atomic_next"(uint64_t *p) nogil


# ------------------------------------------------------------------ hashing

cdef inline uint64_t _fmix64(uint64_t h) noexcept nogil:
    # MurmurHash3's finaliser: every input bit reaches every output bit.
    h ^= h >> 33
    h *= 0xFF51AFD7ED558CCDULL
    h ^= h >> 33
    h *= 0xC4CEB9FE1A85EC53ULL
    h ^= h >> 33
    return h


cdef inline uint32_t _hash(const uint8_t *key, uint32_t n,
                           uint64_t seed) noexcept nogil:
    cdef:
        uint64_t h = seed ^ (n * 0x9E3779B97F4A7C15ULL)
        uint64_t w
        uint32_t i = 0
    while i + 8 <= n:
        memcpy(&w, key + i, 8)
        h = _fmix64(h ^ w) + 0x9E3779B97F4A7C15ULL
        i += 8
    if i < n:
        w = 0
        memcpy(&w, key + i, n - i)
        h = _fmix64(h ^ w)
    h = _fmix64(h)
    return <uint32_t>(h ^ (h >> 32))


# -------------------------------------------------------------- the entries

cdef nf_entry *nf_cache_entry(nf_cache *c, uint32_t index) noexcept nogil:
    return <nf_entry *>(c.slab + <size_t>index * c.entry_size)


cdef inline uint8_t *_key(nf_cache *c, nf_entry *e) noexcept nogil:
    return (<uint8_t *>e) + c.key_off


cdef inline uint32_t _index(nf_cache *c, nf_entry *e) noexcept nogil:
    return <uint32_t>((<uint8_t *>e - c.slab) // c.entry_size)


# Each list is threaded through the entries by index. The timer list (idle
# or end) uses t_prev/t_next, the active list a_prev/a_next.

cdef inline void _t_append(nf_cache *c, nf_list *l, uint32_t i) noexcept nogil:
    cdef nf_entry *e = nf_cache_entry(c, i)
    e.t_prev = l.tail
    e.t_next = NF_NIL
    if l.tail == NF_NIL:
        l.head = i
    else:
        nf_cache_entry(c, l.tail).t_next = i
    l.tail = i


cdef inline void _t_remove(nf_cache *c, nf_list *l, uint32_t i) noexcept nogil:
    cdef nf_entry *e = nf_cache_entry(c, i)
    if e.t_prev == NF_NIL:
        l.head = e.t_next
    else:
        nf_cache_entry(c, e.t_prev).t_next = e.t_next
    if e.t_next == NF_NIL:
        l.tail = e.t_prev
    else:
        nf_cache_entry(c, e.t_next).t_prev = e.t_prev


cdef inline void _a_append(nf_cache *c, uint32_t i) noexcept nogil:
    cdef nf_entry *e = nf_cache_entry(c, i)
    e.a_prev = c.active.tail
    e.a_next = NF_NIL
    if c.active.tail == NF_NIL:
        c.active.head = i
    else:
        nf_cache_entry(c, c.active.tail).a_next = i
    c.active.tail = i
    e.on_active_list = 1


cdef inline void _a_remove(nf_cache *c, uint32_t i) noexcept nogil:
    cdef nf_entry *e = nf_cache_entry(c, i)
    if not e.on_active_list:
        return
    if e.a_prev == NF_NIL:
        c.active.head = e.a_next
    else:
        nf_cache_entry(c, e.a_prev).a_next = e.a_next
    if e.a_next == NF_NIL:
        c.active.tail = e.a_prev
    else:
        nf_cache_entry(c, e.a_next).a_prev = e.a_prev
    e.on_active_list = 0


# ------------------------------------------------------------ the hash table

cdef uint32_t _find(nf_cache *c, const uint8_t *key, uint32_t h,
                    uint32_t *slot) noexcept nogil:
    """The entry with this key, or NF_NIL with *slot the empty slot where it
    would go. The table is never more than half full, so a probe ends."""
    cdef:
        uint32_t i = h & c.slot_mask
        uint64_t s
        uint32_t index
    while True:
        s = c.slots[i]
        if s == 0:
            slot[0] = i
            return NF_NIL
        if <uint32_t>(s >> 32) == h:
            index = <uint32_t>(s & 0xFFFFFFFFULL) - 1
            if memcmp(_key(c, nf_cache_entry(c, index)), key,
                      c.key_len) == 0:
                slot[0] = i
                return index
        i = (i + 1) & c.slot_mask


cdef void _unslot(nf_cache *c, uint32_t index) noexcept nogil:
    """Take an entry out of the table, shifting the rest of its probe run
    back so no lookup needs a tombstone to get past the gap."""
    cdef:
        nf_entry *e = nf_cache_entry(c, index)
        uint64_t want = ((<uint64_t>e.hash) << 32) | (<uint64_t>index + 1)
        uint32_t i = e.hash & c.slot_mask
        uint32_t j, home
    while c.slots[i] != want:
        i = (i + 1) & c.slot_mask
    j = i
    while True:
        j = (j + 1) & c.slot_mask
        if c.slots[j] == 0:
            break
        home = <uint32_t>(c.slots[j] >> 32) & c.slot_mask
        # The entry at j may move back to the gap at i only if its home
        # slot is not in (i, j], cyclically.
        if i <= j:
            if i < home <= j:
                continue
        elif i < home or home <= j:
            continue
        c.slots[i] = c.slots[j]
        i = j
    c.slots[i] = 0


# ---------------------------------------------------------- export and free

cdef inline void _export(nf_cache *c, nf_entry *e, uint8_t reason) noexcept nogil:
    """Send the entry's record, if it has one, and leave the flow with an
    empty record, off the active list."""
    if e.packets:
        if c.sink != NULL:
            c.sink(c.sink_ctx, c, e, reason)
        c.stats.records += 1
        c.stats.ended[reason] += 1
    e.packets = 0
    e.octets = 0
    if e.state != NF_ENDED:
        e.state = NF_QUIET
    _a_remove(c, _index(c, e))


cdef void _free(nf_cache *c, uint32_t index) noexcept nogil:
    cdef nf_entry *e = nf_cache_entry(c, index)
    _a_remove(c, index)
    if e.on_end_list:
        _t_remove(c, &c.end, index)
    else:
        _t_remove(c, &c.idle, index)
    _unslot(c, index)
    e.state = NF_FREE
    e.t_next = c.free_head
    c.free_head = index
    c.used -= 1


cdef inline uint8_t _ended_reason(nf_entry *e, uint8_t reason) noexcept nogil:
    # A flow that has seen FIN or RST is reported as ended by it, whatever
    # timer gets to it first.
    return NF_END_OF_FLOW if e.state == NF_ENDED else reason


cdef uint32_t _take_entry(nf_cache *c) noexcept nogil:
    """A free entry, evicting the longest-idle flow when there is none."""
    cdef:
        uint32_t index
        nf_entry *e
    if c.free_head == NF_NIL:
        index = c.idle.head if c.idle.head != NF_NIL else c.end.head
        e = nf_cache_entry(c, index)
        _export(c, e, NF_END_RESOURCES)
        _free(c, index)
        c.stats.evictions += 1
    index = c.free_head
    c.free_head = nf_cache_entry(c, index).t_next
    c.used += 1
    return index


# ------------------------------------------------------------- the meter

cdef inline void _open_record(nf_cache *c, nf_entry *e, uint32_t index,
                              const nf_pkt *pkt, int64_t ts,
                              int64_t clock) noexcept nogil:
    cdef:
        uint32_t k
        uint8_t *first = (<uint8_t *>e) + c.first_off
        const uint8_t *src = <const uint8_t *>pkt
    for k in range(c.n_first_ops):
        memcpy(first + c.first_ops[k].dst, src + c.first_ops[k].src,
               c.first_ops[k].width)
    e.ts_first = ts
    e.clock_start = clock
    e.len_min = pkt.octets
    e.len_max = pkt.octets
    e.ttl_min = pkt.ipTTL
    e.ttl_max = pkt.ipTTL
    e.tcp_flags[0] = 0
    e.tcp_flags[1] = 0
    if e.state != NF_ENDED:
        e.state = NF_OPEN
    if c.active_ns:
        _a_append(c, index)


cdef void _meter(nf_cache *c, const nf_pkt *pkt, int64_t ts,
                 int64_t clock) noexcept nogil:
    cdef:
        uint8_t key[NF_MAX_KEY]
        const uint8_t *src = <const uint8_t *>pkt
        uint32_t k, h, slot, index
        uint16_t vid
        nf_entry *e
    for k in range(c.n_key_ops):
        memcpy(key + c.key_ops[k].dst, src + c.key_ops[k].src,
               c.key_ops[k].width)
    h = _hash(key, c.key_len, c.seed)
    index = _find(c, key, h, &slot)
    if index == NF_NIL:
        if c.free_head == NF_NIL:
            index = _take_entry(c)
            # The eviction shifted the table, so look for the slot again.
            _find(c, key, h, &slot)
        else:
            index = _take_entry(c)
        e = nf_cache_entry(c, index)
        memset(e, 0, c.entry_size)
        memcpy(_key(c, e), key, c.key_len)
        e.hash = h
        e.state = NF_QUIET
        e.clock_last = clock
        if c.flow_ids != NULL:
            e.flow_id = _atomic_next(c.flow_ids)
        else:
            e.flow_id = c.next_flow_id
            c.next_flow_id += 1
        if pkt.local_origin:
            # Rule 4: the host's own traffic. It came in on no interface;
            # the kernel says which one it leaves by.
            e.direction = 1
            e.if_in = 0
            e.if_out = pkt.out_ifindex
        else:
            e.direction = 0
            e.if_in = c.if_in
            if c.vlan_if != NULL:
                # The VLAN subinterface the frame is delivered to. Read
                # once per flow: the tag is part of the key (see FlowCache).
                vid = ((pkt.vlanId[0] & 0x0F) << 8) | pkt.vlanId[1]
                if c.vlan_if[vid]:
                    e.if_in = c.vlan_if[vid]
            e.if_out = 0            # the egress lookup comes later
        c.slots[slot] = ((<uint64_t>h) << 32) | (<uint64_t>index + 1)
        _t_append(c, &c.idle, index)
        c.stats.flows_created += 1
    e = nf_cache_entry(c, index)

    # Split before any counter outgrows the width it is exported in. A
    # split of an ended flow stays ended, on the end list.
    if e.packets and (e.octets > c.max_octets - pkt.octets or
                      e.packets >= c.max_packets):
        _export(c, e, _ended_reason(e, NF_END_FORCED))
    if (e.octets_total > c.max_octets_total - pkt.octets or
            e.packets_total >= c.max_packets_total):
        _export(c, e, _ended_reason(e, NF_END_FORCED))
        e.octets_total = 0
        e.packets_total = 0
    if e.packets == 0:
        _open_record(c, e, index, pkt, ts, clock)

    e.packets += 1
    e.octets += pkt.octets
    e.packets_total += 1
    e.octets_total += pkt.octets
    e.ts_last = ts
    e.clock_last = clock
    e.tcp_flags[0] |= pkt.tcpControlBits[0]
    e.tcp_flags[1] |= pkt.tcpControlBits[1]
    if pkt.octets < e.len_min:
        e.len_min = pkt.octets
    if pkt.octets > e.len_max:
        e.len_max = pkt.octets
    if pkt.ipTTL < e.ttl_min:
        e.ttl_min = pkt.ipTTL
    if pkt.ipTTL > e.ttl_max:
        e.ttl_max = pkt.ipTTL

    if e.on_end_list:
        return
    if pkt.tcp_end:
        e.state = NF_ENDED
        e.clock_end = clock
        _t_remove(c, &c.idle, index)
        _t_append(c, &c.end, index)
        e.on_end_list = 1
    elif c.idle.tail != index:
        _t_remove(c, &c.idle, index)
        _t_append(c, &c.idle, index)


cdef void nf_cache_offer(nf_cache *c, int result, const nf_pkt *pkt,
                         int64_t ts, int64_t clock) noexcept nogil:
    """Count one extracted packet into the cache: ``result`` is the
    extractor's return value, ``ts`` the packet's time and ``clock`` the
    expiry clock, both in nanoseconds."""
    c.stats.packets += 1
    # Any packet tells the time, metered or not.
    if clock > c.now:
        c.now = clock
    if not c.has_origin:
        c.ts_origin = ts
        c.has_origin = 1
    if result == NF_IPV4 or result == NF_IPV6:
        if c.ip_version and c.ip_version != result:
            c.stats.other_family += 1
            return
    elif result == NF_NOT_IP:
        c.stats.not_ip += 1
        return
    elif result == NF_TRUNCATED:
        c.stats.truncated += 1
        return
    else:
        c.stats.malformed += 1
        return
    if pkt.status & NF_ST_NO_TRANSPORT:
        c.stats.no_transport += 1
    if pkt.status & NF_ST_FRAGMENT:
        c.stats.fragments += 1
    c.stats.metered += 1
    c.stats.octets += pkt.octets
    _meter(c, pkt, ts, c.now)


cdef void nf_cache_expire(nf_cache *c, int64_t clock) noexcept nogil:
    """One expiry pass at ``clock``: export every record whose timeout has
    passed. Stops at the first entry on each list that has not expired."""
    cdef:
        uint32_t index
        nf_entry *e
    if clock > c.now:
        c.now = clock
    clock = c.now
    while c.active.head != NF_NIL:
        index = c.active.head
        e = nf_cache_entry(c, index)
        if e.clock_start + c.active_ns > clock:
            break
        if e.state == NF_ENDED:
            _export(c, e, NF_END_OF_FLOW)
            _free(c, index)
        else:
            _export(c, e, NF_END_ACTIVE)
    while c.idle.head != NF_NIL:
        index = c.idle.head
        e = nf_cache_entry(c, index)
        if e.clock_last + c.idle_ns > clock:
            break
        _export(c, e, NF_END_IDLE)
        _free(c, index)
    while c.end.head != NF_NIL:
        index = c.end.head
        e = nf_cache_entry(c, index)
        if e.clock_end + c.end_delay_ns > clock:
            break
        _export(c, e, NF_END_OF_FLOW)
        _free(c, index)


cdef void nf_cache_flush(nf_cache *c, uint8_t reason) noexcept nogil:
    """Export every open record and empty the cache."""
    cdef uint32_t index
    while c.idle.head != NF_NIL:
        index = c.idle.head
        _export(c, nf_cache_entry(c, index), reason)
        _free(c, index)
    while c.end.head != NF_NIL:
        index = c.end.head
        _export(c, nf_cache_entry(c, index), NF_END_OF_FLOW)
        _free(c, index)


# ------------------------------------------------------ the offline driver

# Records collected for Python (nf_collector, cache.pxd). The offline
# driver and the tests use this; a live engine sends to its writers only.
cdef void _collect(void *ctx, nf_cache *c, nf_entry *e,
                   uint8_t reason) noexcept nogil:
    cdef:
        nf_collector *out = <nf_collector *>ctx
        size_t need = out.length + out.record_size
        size_t grow
        uint8_t *buf
    if need > out.capacity:
        grow = out.capacity * 2 if out.capacity else out.record_size * 256
        while grow < need:
            grow *= 2
        buf = <uint8_t *>realloc(out.buf, grow)
        if buf == NULL:
            out.lost += 1
            return
        out.buf = buf
        out.capacity = grow
    buf = out.buf + out.length
    memcpy(buf, &c.now, 8)
    buf[8] = reason
    memcpy(buf + 16, e, c.entry_size)
    out.length = need


# The cache's sink (nf_fanout, cache.pxd).
cdef void _fan_out(void *ctx, nf_cache *c, nf_entry *e,
                   uint8_t reason) noexcept nogil:
    cdef:
        nf_fanout *fan = <nf_fanout *>ctx
        int i
    if fan.collect:
        _collect(fan.collector, c, e, reason)
    for i in range(fan.n_writers):
        nf_writer_add(<nf_writer *>fan.writers[i], e, reason,
                      c.now + c.export_offset)


cdef void nf_cache_flush_writers(nf_cache *c) noexcept nogil:
    """Send what every writer has; called after each expiry pass."""
    cdef:
        nf_fanout *fan = <nf_fanout *>c.sink_ctx
        int i
    for i in range(fan.n_writers):
        nf_writer_flush(<nf_writer *>fan.writers[i],
                        c.now + c.export_offset)


cdef uint32_t nf_cache_copy(nf_cache *c, uint32_t cursor, uint32_t limit,
                            uint8_t *out, uint32_t *count) noexcept nogil:
    """Copy up to ``limit`` live entries, from slab index ``cursor`` on,
    to ``out`` (``limit * entry_size`` bytes). Returns the index to carry
    on from, or NF_NIL at the end. For cache views: the capture thread
    calls it between batches, so the caller never reads a live table."""
    cdef:
        uint32_t n = 0
        nf_entry *e
    while cursor < c.capacity and n < limit:
        e = nf_cache_entry(c, cursor)
        if e.state != NF_FREE:
            memcpy(out + <size_t>n * c.entry_size, e, c.entry_size)
            n += 1
        cursor += 1
    count[0] = n
    return cursor if cursor < c.capacity else NF_NIL


cdef struct _run:
    nf_cache *cache
    int linktype
    int64_t scan_ns
    int64_t next_scan
    nf_pkt pkt


cdef void _on_packet(unsigned char *user, const pcap_pkthdr *h,
                     const unsigned char *data) noexcept nogil:
    cdef:
        _run *run = <_run *>user
        int64_t ts = (<int64_t>h.ts.tv_sec) * 1000000000 + h.ts.tv_usec
        int result
    if run.linktype == 1:
        result = nf_extract_ether(data, h.caplen, h.len, &run.pkt)
    elif run.linktype == 239:
        result = nf_extract_nflog(data, h.caplen, h.len, &run.pkt)
    else:
        result = nf_extract_ip(data, h.caplen, h.len, &run.pkt)
    # A file has no other clock: packet time drives expiry too.
    nf_cache_offer(run.cache, result, &run.pkt, ts, ts)
    if run.cache.now >= run.next_scan:
        nf_cache_expire(run.cache, run.cache.now)
        nf_cache_flush_writers(run.cache)
        run.next_scan = run.cache.now + run.scan_ns


def _limit(widths, element_id):
    """The largest value an element's exported width holds."""
    width = widths.get(element_id)
    return _U64_MAX if width is None else (1 << (8 * width)) - 1


_IP_LINKTYPES = (LINKTYPE_RAW, LINKTYPE_RAW_IANA, LINKTYPE_IPV4,
                 LINKTYPE_IPV6)


def _record_layout(match, collect):
    """Check a record's field lists and work out where each field's value
    comes from. Returns (key fields, first-packet fields, collected fields,
    exported widths), each field as its FieldSpec."""
    seen = set()
    key = []
    first = []
    fields = []
    widths = {}
    if not match:
        raise ValueError('a flow record needs at least one match field')
    for name in match:
        spec = FIELDS_BY_NAME.get(name)
        if spec is None:
            raise ValueError('%r is not a known information element' %
                             (name,))
        if MATCH not in spec.uses:
            raise ValueError('%s cannot be a match field' % name)
        if name in seen:
            raise ValueError('%s is listed twice' % name)
        seen.add(name)
        key.append(spec)
        widths[spec.element_id] = spec.default_length
    for item in collect:
        if isinstance(item, (list, tuple)):
            name, length = item
        else:
            name, length = item, None
        spec = FIELDS_BY_NAME.get(name)
        if spec is None:
            raise ValueError('%r is not a known information element' %
                             (name,))
        if spec.group is Group.REJECTED:
            raise ValueError('%s cannot be exported: %s' %
                             (name, spec.reason))
        if COLLECT not in spec.uses:
            raise ValueError('%s cannot be a collect field' % name)
        if name in seen:
            raise ValueError('%s is listed twice' % name)
        seen.add(name)
        if length is None:
            length = spec.default_length
        elif not (spec.reducible and 0 < length <= spec.default_length):
            raise ValueError('%s cannot be sent in %r bytes' % (name, length))
        widths[spec.element_id] = length
        if spec.rule is Rule.FIRST and spec.element_id in PACKET_FIELDS:
            first.append(spec)
        fields.append(spec)
    return key, first, fields, widths


cdef long _walk(nf_cache *c, nf_list *l, bint end) except -1:
    """Check one timer list for FlowCache._verify; return its length."""
    cdef:
        long n = 0
        uint32_t prev = NF_NIL
        uint32_t index = l.head
        int64_t last = -(1 << 62)
        int64_t stamp
        nf_entry *e
    while index != NF_NIL:
        e = nf_cache_entry(c, index)
        assert e.state != NF_FREE, 'entry %d: free' % index
        assert e.on_end_list == end, 'entry %d: wrong list' % index
        assert e.t_prev == prev, 'entry %d: back link' % index
        stamp = e.clock_end if end else e.clock_last
        assert stamp >= last, 'entry %d: out of order' % index
        last = stamp
        prev = index
        index = e.t_next
        n += 1
        assert n <= c.capacity, 'list loops'
    assert l.tail == prev, 'tail'
    return n


cdef class FlowIds:
    """A flowId counter shared by the caches of one engine (their capture
    threads), so every flow gets its own ID (RFC 5102 ``flowId``: unique
    within the observation domain). One atomic add per new flow."""

    def __cinit__(self, first=1):
        self.next = first

    @property
    def value(self):
        """The next ID to be given out."""
        return self.next


cdef class FlowCache:
    """One flow cache, for one capture thread.

    :param match: the record's key fields, as IANA names.
    :param collect: its non-key fields: names, or ``[name, length]`` to send
        a counter in fewer bytes.
    :param entries: how many flows the cache holds.
    :param inactive: idle timeout, seconds.
    :param active: active timeout, seconds; 0 for none.
    :param end_delay: seconds a TCP flow is kept after FIN or RST, so the
        last packets of the close are in its record.
    :param ip_version: 4 or 6 to meter only that family (a monitor's
        ``ip`` or ``ipv6`` attachment), or 0 for both.
    :param uptime_base: packet time (ns) that v9's sysUpTime counts from,
        for flowStartSysUpTime / flowEndSysUpTime; the engine's start in a
        live run. By default the time of the first packet offered.
    :param seed: the hash seed; random by default.
    :param exporters: ``ExportStream`` objects; each record is encoded for
        every one of them as it expires.
    :param keep: also keep the records for :meth:`take`.
    :param ingress_interface: the ifIndex reported as ``ingressInterface``
        for flows captured here (the live engine's capture interface).
    :param vlan_interfaces: {VLAN ID: ifIndex}: frames whose outermost tag
        has one of these IDs are reported on that ifIndex instead (the VLAN
        subinterface they are delivered to). The tag then becomes part of
        every flow's key, even when ``vlanId`` is not a match field, so
        flows on two VLANs are never merged.
    :param flow_ids: a :class:`FlowIds` shared by the caches of one
        engine, so ``flowId`` is unique across them. By default each cache
        counts from 1.
    :param observation_point_id: for ``observationPointId`` (138).

    Records come out of :meth:`take` as dicts keyed by IANA name, in record
    order (match fields, then collect fields), with values as
    ``packets.protos.netflow`` would decode them. Fields an export stream
    supplies (144, 149, 130, 131) are not in them.
    """
    def __cinit__(self):
        memset(&self.c, 0, sizeof(nf_cache))
        memset(&self.out, 0, sizeof(nf_collector))
        memset(&self.fan, 0, sizeof(nf_fanout))

    def __init__(self, match, collect=(), *, int entries=65536,
                 double inactive=15, double active=1800,
                 double end_delay=1, int ip_version=0, uptime_base=None,
                 seed=None, exporters=(), bint keep=True,
                 ingress_interface=0, vlan_interfaces=None,
                 FlowIds flow_ids=None, observation_point_id=None):
        cdef:
            uint32_t slots = 1
            uint32_t offset
            uint32_t index
            size_t entry_size
            nf_cache *c
        if self.c.slab != NULL:
            raise TypeError('a FlowCache is set up once, when it is made')
        if entries < 1 or entries > (1 << 30):
            raise ValueError('entries must be between 1 and 2**30')
        if inactive <= 0 or active < 0 or end_delay < 0:
            raise ValueError('timeouts must not be negative, and the '
                             'inactive timeout must be positive')
        if ip_version not in (0, 4, 6):
            raise ValueError('ip_version must be 4, 6 or 0')
        key, first, fields, widths = _record_layout(match, collect)
        hidden = []
        if vlan_interfaces:
            for vid, ifindex in vlan_interfaces.items():
                if not 1 <= vid <= 4094 or not 0 < ifindex <= 0xFFFFFFFF:
                    raise ValueError('bad VLAN interface %r: %r' %
                                     (vid, ifindex))
            if all(spec.element_id != 58 for spec in key):
                hidden.append(FIELDS_BY_NAME['vlanId'])
        if (any(spec.element_id == 138 for spec in fields) and
                observation_point_id is None):
            raise ValueError('observationPointId needs '
                             'observation_point_id')
        self._observation_point = observation_point_id
        self.match = tuple(match)
        self.collect = tuple(collect)
        self._key_specs = tuple(key)
        self._first_specs = tuple(first)
        self._fields = tuple(key) + tuple(fields)
        self._uptime_base = uptime_base

        c = &self.c
        offset = 0
        self._key_at = {}
        for spec in key:
            src, width = PACKET_FIELDS[spec.element_id]
            c.key_ops[c.n_key_ops] = nf_op(src=src, dst=offset, width=width)
            c.n_key_ops += 1
            self._key_at[spec.element_id] = (offset, width)
            offset += width
        for spec in hidden:
            # Part of the key, not of the record.
            src, width = PACKET_FIELDS[spec.element_id]
            c.key_ops[c.n_key_ops] = nf_op(src=src, dst=offset, width=width)
            c.n_key_ops += 1
            offset += width
        c.key_len = offset
        offset = 0
        self._first_at = {}
        for spec in first:
            src, width = PACKET_FIELDS[spec.element_id]
            c.first_ops[c.n_first_ops] = nf_op(src=src, dst=offset,
                                                width=width)
            c.n_first_ops += 1
            self._first_at[spec.element_id] = (offset, width)
            offset += width
        c.first_len = offset
        c.key_off = sizeof(nf_entry)
        c.first_off = c.key_off + c.key_len
        entry_size = (c.first_off + c.first_len + 7) & ~(<size_t>7)
        c.entry_size = <uint32_t>entry_size

        c.max_octets = _limit(widths, 1)
        c.max_packets = _limit(widths, 2)
        c.max_octets_total = _limit(widths, 85)
        c.max_packets_total = _limit(widths, 86)
        c.idle_ns = <int64_t>(inactive * 1e9)
        c.active_ns = <int64_t>(active * 1e9)
        c.end_delay_ns = <int64_t>(end_delay * 1e9)
        c.ip_version = ip_version
        if seed is None:
            seed = int.from_bytes(os.urandom(8), 'little')
        c.seed = seed

        c.capacity = entries
        while slots < 2 * <uint32_t>entries:
            slots <<= 1
        c.slot_mask = slots - 1
        c.slab = <uint8_t *>calloc(entries, entry_size)
        c.slots = <uint64_t *>calloc(slots, sizeof(uint64_t))
        if c.slab == NULL or c.slots == NULL:
            raise MemoryError()
        for index in range(entries):
            nf_cache_entry(c, index).t_next = (index + 1 if index + 1 < entries
                                               else NF_NIL)
        c.free_head = 0
        c.idle.head = c.idle.tail = NF_NIL
        c.end.head = c.end.tail = NF_NIL
        c.active.head = c.active.tail = NF_NIL
        c.now = -(1 << 62)
        self.out.record_size = 16 + entry_size
        c.if_in = ingress_interface
        c.next_flow_id = 1
        if vlan_interfaces:
            c.vlan_if = <uint32_t *>calloc(4096, sizeof(uint32_t))
            if c.vlan_if == NULL:
                raise MemoryError()
            for vid, ifindex in vlan_interfaces.items():
                c.vlan_if[vid] = ifindex
        self._flow_ids = flow_ids
        if flow_ids is not None:
            c.flow_ids = &flow_ids.next
        self.fan.collector = &self.out
        self.fan.collect = keep
        c.sink = _fan_out
        c.sink_ctx = &self.fan
        self._attach(exporters, widths)

    def _attach(self, exporters, widths):
        cdef:
            Writer writer
            nf_cache *c = &self.c
        # Here, not at module level: export cimports this module, so
        # importing export first would find this one half made.
        from packets.nfengine.export import entry_offsets
        at = {eid: c.key_off + offset
              for eid, (offset, _) in self._key_at.items()}
        at.update({eid: c.first_off + offset
                   for eid, (offset, _) in self._first_at.items()})
        fields = [(spec, widths[spec.element_id]) for spec in self._fields]
        keys = {spec.element_id for spec in self._key_specs}
        writers = []
        for stream in exporters:
            if not isinstance(stream, ExportStream):
                raise TypeError('exporters must be ExportStream objects')
            if (<ExportStream>stream).version == 5 and c.ip_version != 4:
                raise ValueError('NetFlow v5 carries IPv4 only: the cache '
                                 'needs ip_version=4')
            writer = Writer.__new__(Writer)
            writer.setup(stream, c, fields, at, entry_offsets(), keys,
                         self._observation_point)
            writers.append(writer)
        self.writers = tuple(writers)
        if writers:
            self.fan.writers = <void **>calloc(len(writers),
                                               sizeof(void *))
            if self.fan.writers == NULL:
                raise MemoryError()
            for i, writer in enumerate(writers):
                self.fan.writers[i] = <void *>&writer.w
            self.fan.n_writers = len(writers)

    def __dealloc__(self):
        free(self.fan.writers)
        free(self.c.vlan_if)
        free(self.c.slab)
        free(self.c.slots)
        free(self.out.buf)

    def __len__(self):
        return self.c.used

    @property
    def stats(self):
        """The cache's counters, as a dict."""
        cdef nf_stats s = self.c.stats
        return {
            'packets': s.packets, 'metered': s.metered, 'octets': s.octets,
            'not_ip': s.not_ip, 'malformed': s.malformed,
            'truncated': s.truncated, 'other_family': s.other_family,
            'no_transport': s.no_transport, 'fragments': s.fragments,
            'flows_created': s.flows_created, 'records': s.records,
            'idle': s.ended[1], 'active': s.ended[2],
            'end_of_flow': s.ended[3], 'forced': s.ended[4],
            'lack_of_resources': s.ended[5], 'evictions': s.evictions,
            'lost': self.out.lost,
        }

    def offer(self, data, int64_t ts, clock=None, *,
              int linktype=LINKTYPE_ETHERNET, wirelen=None):
        """Meter one packet. ``ts`` is its time in nanoseconds since the
        Unix epoch, and ``clock`` the expiry clock (``ts`` by default). Does
        not run an expiry pass: call :meth:`expire` for that."""
        cdef:
            const uint8_t[::1] mv = (data if isinstance(data, bytes)
                                     else bytes(data))
            uint32_t n = mv.shape[0]
            uint32_t wire = n if wirelen is None else wirelen
            const uint8_t *ptr = &mv[0] if n else <const uint8_t *>b''
            nf_pkt pkt
            int result
        if linktype == LINKTYPE_ETHERNET:
            result = nf_extract_ether(ptr, n, wire, &pkt)
        elif linktype == LINKTYPE_NFLOG:
            result = nf_extract_nflog(ptr, n, wire, &pkt)
        elif linktype in _IP_LINKTYPES:
            result = nf_extract_ip(ptr, n, wire, &pkt)
        else:
            raise ValueError('link type %d is not supported' % linktype)
        nf_cache_offer(&self.c, result, &pkt, ts,
                       ts if clock is None else clock)

    def expire(self, int64_t clock):
        """Run one expiry pass at ``clock`` (nanoseconds), then send what
        the exporters have."""
        nf_cache_expire(&self.c, clock)
        nf_cache_flush_writers(&self.c)

    def flush(self, int reason=NF_END_FORCED):
        """Export every record and empty the cache."""
        if not 1 <= reason <= 5:
            raise ValueError('reason must be a flowEndReason, 1 to 5')
        nf_cache_flush(&self.c, <uint8_t>reason)
        nf_cache_flush_writers(&self.c)

    def run_pcap(self, path, bpf=None, *, double scan_interval=0.1,
                 bint flush=True):
        """Meter every packet of a pcap or pcapng file, with packet time as
        the expiry clock and an expiry pass every ``scan_interval`` seconds
        of it. ``bpf`` is an optional capture filter. Unless ``flush`` is
        false, every flow still cached at the end is exported with
        flowEndReason 4 (forced end). The records are kept for
        :meth:`take`."""
        cdef:
            char errbuf[512]
            pcap_t *handle
            bpf_program prog
            _run run
            int rc
            bytes cpath = os.fsencode(path)
            bytes cbpf
        handle = pcap_open_offline_with_tstamp_precision(
            cpath, PCAP_TSTAMP_PRECISION_NANO, errbuf)
        if handle == NULL:
            raise OSError((<char *>errbuf).decode('utf-8', 'replace'))
        try:
            run.linktype = pcap_datalink(handle)
            if (run.linktype not in (LINKTYPE_ETHERNET, LINKTYPE_NFLOG) and
                    run.linktype not in _IP_LINKTYPES):
                raise ValueError('link type %d is not supported' %
                                 run.linktype)
            if bpf is not None:
                cbpf = bpf.encode()
                if pcap_compile(handle, &prog, cbpf, 1,
                                PCAP_NETMASK_UNKNOWN) != 0:
                    raise ValueError(pcap_geterr(handle).decode(
                        'utf-8', 'replace'))
                rc = pcap_setfilter(handle, &prog)
                pcap_freecode(&prog)
                if rc != 0:
                    raise ValueError(pcap_geterr(handle).decode(
                        'utf-8', 'replace'))
            run.cache = &self.c
            run.scan_ns = <int64_t>(scan_interval * 1e9)
            run.next_scan = -(1 << 62)
            with nogil:
                while True:
                    rc = pcap_dispatch(handle, -1, _on_packet,
                                       <unsigned char *>&run)
                    if rc <= 0:
                        break
            if rc < 0:
                raise OSError(pcap_geterr(handle).decode('utf-8', 'replace'))
        finally:
            pcap_close(handle)
        if flush:
            nf_cache_flush(&self.c, NF_END_FORCED)
        nf_cache_flush_writers(&self.c)

    def _verify(self):
        """Check the cache's internal invariants and raise AssertionError on
        the first one broken. For tests: it walks everything."""
        cdef:
            nf_cache *c = &self.c
            uint32_t i, j, index, home, count, prev
            uint64_t s
            nf_entry *e
            int64_t last
        keys = set()
        count = 0
        for i in range(c.slot_mask + 1):
            s = c.slots[i]
            if s == 0:
                continue
            count += 1
            index = <uint32_t>(s & 0xFFFFFFFFULL) - 1
            assert index < c.capacity, 'slot %d: bad index' % i
            e = nf_cache_entry(c, index)
            assert e.state != NF_FREE, 'slot %d: free entry' % i
            assert e.hash == <uint32_t>(s >> 32), 'slot %d: hash' % i
            key = (<char *>e)[c.key_off:c.key_off + c.key_len]
            assert key not in keys, 'slot %d: key twice' % i
            keys.add(key)
            assert _hash(<uint8_t *>(<char *>key), c.key_len,
                         c.seed) == e.hash, 'slot %d: stale hash' % i
            # Reachable: no empty slot between its home and where it is.
            home = e.hash & c.slot_mask
            j = home
            while j != i:
                assert c.slots[j] != 0, 'slot %d: cut off from home' % i
                j = (j + 1) & c.slot_mask
        assert count == c.used, 'slots %d, used %d' % (count, c.used)

        assert (_walk(c, &c.idle, False) + _walk(c, &c.end, True) ==
                c.used)
        n = 0
        prev = NF_NIL
        last = -(1 << 62)
        index = c.active.head
        while index != NF_NIL:
            e = nf_cache_entry(c, index)
            assert e.on_active_list and e.packets, 'active %d' % index
            assert e.a_prev == prev and e.clock_start >= last
            last = e.clock_start
            prev = index
            index = e.a_next
            n += 1
            assert n <= c.capacity, 'active list loops'
        assert c.active.tail == prev
        n = 0
        index = c.free_head
        while index != NF_NIL:
            assert nf_cache_entry(c, index).state == NF_FREE
            index = nf_cache_entry(c, index).t_next
            n += 1
            assert n <= c.capacity, 'free chain loops'
        assert n + c.used == c.capacity, 'free %d + used %d' % (n, c.used)

    def take(self):
        """Return the records exported so far, oldest first, and forget
        them."""
        cdef:
            size_t at = 0
            size_t size = self.out.record_size
            int64_t clock
            uint8_t reason
            nf_entry *e
            const uint8_t *raw
        records = []
        while at < self.out.length:
            raw = self.out.buf + at
            memcpy(&clock, raw, 8)
            reason = raw[8]
            e = <nf_entry *>(raw + 16)
            records.append(self._record(e, reason, clock))
            at += size
        self.out.length = 0
        return records

    def entries(self, cursor=0, int count=1000):
        """One page of the cache's flows, as they stand: (records, next
        cursor), the cursor None at the end. Records are as :meth:`take`
        gives them, without ``flowEndReason``. Only for a cache no capture
        thread is running; a running one pages through its Capture."""
        cdef:
            uint32_t n = 0
            uint32_t at
            bytearray buf
        if count < 1:
            raise ValueError('count must be positive')
        if cursor is None or cursor >= self.c.capacity:
            return [], None
        if count > self.c.capacity:
            count = self.c.capacity
        buf = bytearray(<size_t>count * self.c.entry_size)
        at = nf_cache_copy(&self.c, cursor, count, <uint8_t *><char *>buf,
                           &n)
        return (self._format(<uint8_t *><char *>buf, n, self.c.entry_size,
                             self.c.now),
                None if at == NF_NIL else at)

    cdef list _format(self, const uint8_t *buf, size_t count, size_t stride,
                      int64_t clock):
        """Records for ``count`` copied entries, ``stride`` bytes apart."""
        cdef size_t i
        out = []
        for i in range(count):
            record = self._record(<nf_entry *>(buf + i * stride), 0, clock)
            record.pop('flowEndReason', None)
            out.append(record)
        return out

    cdef dict _record(self, nf_entry *e, uint8_t reason, int64_t clock):
        cdef:
            char *key = (<char *>e) + self.c.key_off
            char *first = (<char *>e) + self.c.first_off
            int64_t base
        base = (self._uptime_base if self._uptime_base is not None
                else self.c.ts_origin)
        record = {}
        for spec in self._fields:
            eid = spec.element_id
            if eid in self._key_at:
                offset, width = self._key_at[eid]
                value = spec.from_wire(key[offset:offset + width])
            elif eid in self._first_at:
                offset, width = self._first_at[eid]
                value = spec.from_wire(first[offset:offset + width])
            elif eid == 1:
                value = e.octets
            elif eid == 2:
                value = e.packets
            elif eid == 85:
                value = e.octets_total
            elif eid == 86:
                value = e.packets_total
            elif eid == 6:
                value = (e.tcp_flags[0] << 8) | e.tcp_flags[1]
            elif eid == 25:
                value = e.len_min
            elif eid == 26:
                value = e.len_max
            elif eid == 52:
                value = e.ttl_min
            elif eid == 53:
                value = e.ttl_max
            elif eid == 136:
                value = reason
            elif eid == 10:
                value = e.if_in
            elif eid == 14:
                value = e.if_out
            elif eid == 61:
                value = e.direction
            elif eid == 148:
                value = e.flow_id
            elif eid == 3:
                value = 1
            elif eid == 138:
                value = self._observation_point
            elif eid in (144, 149, 130, 131):
                continue            # the export stream's, not the cache's
            elif eid in (22, 21):
                stamp = e.ts_first if eid == 22 else e.ts_last
                value = ((stamp - base) // 1000000) & 0xFFFFFFFF
            elif eid in (150, 151):
                value = (e.ts_first if eid == 150 else e.ts_last) // 10**9
            elif eid in (152, 153):
                value = (e.ts_first if eid == 152 else e.ts_last) // 10**6
            elif eid in (154, 155):
                value = (e.ts_first if eid == 154 else e.ts_last) // 1000
            elif eid in (156, 157):
                value = e.ts_first if eid == 156 else e.ts_last
            elif eid in (158, 159):
                # Microseconds before the export time in the message
                # header (RFC 5102), which is whole seconds; the export is
                # the expiry pass, at clock. Never negative.
                stamp = e.ts_first if eid == 158 else e.ts_last
                value = max(0, (clock + self.c.export_offset) // 10**9 *
                            10**6 - stamp // 1000)
            else:
                raise AssertionError('no value for %s' % spec.name)
            record[spec.name] = value
        return record
