# cython: language_level=3
# Copyright (c) 2026 Riverbed Technology, Inc.
#
# This software is licensed under the terms and conditions of the MIT License
# accompanying the software ("License").  This software is distributed "AS IS"
# as set forth in the License.

"""The flow cache: one capture thread's flows, in C.

See cache.pyx for how it works. The functions declared here are the
interface the capture loop and the encoder use; all of them run without
the GIL, never allocate and never raise.
"""

from libc.stdint cimport int64_t, uint8_t, uint16_t, uint32_t, uint64_t

from packets.nfengine.extract cimport nf_pkt

# flowEndReason values (IANA "flowEndReason" registry; RFC 5102 / 7012).
cdef enum:
    NF_END_IDLE = 1         # idle timeout
    NF_END_ACTIVE = 2       # active timeout
    NF_END_OF_FLOW = 3      # end of flow detected (TCP FIN or RST)
    NF_END_FORCED = 4       # forced end: flush, reconfiguration, or a
                            # counter about to outgrow its exported width
    NF_END_RESOURCES = 5    # lack of resources: evicted from a full cache

# Entry states.
cdef enum:
    NF_FREE = 0
    NF_OPEN = 1             # a record is open: packets since the last export
    NF_QUIET = 2            # the flow is known, but its record is empty: an
                            # active timeout or a split exported it and no
                            # packet has come since
    NF_ENDED = 3            # FIN or RST seen; exported after the end delay

# The longest key a record can have: every key field at once comes to 83
# bytes.
cdef enum:
    NF_MAX_KEY = 128

cdef enum:
    NF_NIL = 0xFFFFFFFF     # "no entry" in the lists and the free chain

# One flow. The key and the first-packet fields follow it in the slab, at
# nf_cache.key_off and nf_cache.first_off from the entry's start.
cdef struct nf_entry:
    uint32_t t_prev         # the timer list the entry is on: the idle list
    uint32_t t_next         #   (by last packet) or the end list (by FIN)
    uint32_t a_prev         # the active list (by record start), while a
    uint32_t a_next         #   record is open
    uint32_t hash
    uint8_t state
    uint8_t on_end_list
    uint8_t on_active_list
    uint8_t ttl_min
    uint8_t ttl_max
    uint8_t tcp_flags[2]    # OR of every packet's, network byte order
    int64_t clock_start     # expiry clock: record start, last packet, FIN
    int64_t clock_last
    int64_t clock_end
    int64_t ts_first        # packet time, ns since the Unix epoch: the
    int64_t ts_last         #   record's start and end values
    uint64_t octets         # since the record opened (octetDeltaCount)
    uint64_t packets
    uint64_t octets_total   # since the flow was created (octetTotalCount)
    uint64_t packets_total
    uint64_t len_min        # minimum / maximumIpTotalLength
    uint64_t len_max
    uint64_t flow_id        # flowId: unique in the cache for its lifetime
    uint32_t if_in          # ingressInterface / egressInterface, set when
    uint32_t if_out         #   the flow is created
    uint8_t direction       # flowDirection: 0 ingress, 1 egress (the
                            #   host's own traffic, from NFLOG)

cdef struct nf_list:
    uint32_t head
    uint32_t tail

# Copy `width` bytes from offset `src` of an nf_pkt to offset `dst` of the
# key or first-packet area.
cdef struct nf_op:
    uint16_t src
    uint16_t dst
    uint16_t width

cdef struct nf_cache

# Called once for every record exported, before the entry is reused or its
# record reset. `reason` is a flowEndReason value.
ctypedef void (*nf_sink)(void *ctx, nf_cache *cache, nf_entry *entry,
                         uint8_t reason) noexcept nogil

cdef struct nf_stats:
    uint64_t packets        # offered to the cache, of any kind
    uint64_t metered        # counted into a flow
    uint64_t octets         # of the metered packets
    uint64_t not_ip
    uint64_t malformed
    uint64_t truncated
    uint64_t other_family   # IP, but not this cache's address family
    uint64_t no_transport   # metered with the transport fields zero
    uint64_t fragments      # non-first fragments (metered, no ports)
    uint64_t flows_created
    uint64_t records        # records exported
    uint64_t ended[6]       # records by flowEndReason, 1-5
    uint64_t evictions      # entries taken back from a full cache

cdef struct nf_cache:
    # Configuration, fixed when the cache is made.
    uint32_t capacity
    uint32_t entry_size
    uint32_t key_off
    uint32_t key_len
    uint32_t first_off
    uint32_t first_len
    uint32_t n_key_ops
    uint32_t n_first_ops
    nf_op key_ops[64]
    nf_op first_ops[64]
    int64_t idle_ns
    int64_t active_ns       # 0: no active timeout
    int64_t end_delay_ns
    uint64_t max_octets     # largest values the exported widths hold
    uint64_t max_packets
    uint64_t max_octets_total
    uint64_t max_packets_total
    uint8_t ip_version      # 4 or 6, or 0 for both
    uint32_t if_in          # the capture interface's reported ifIndex
    uint32_t *vlan_if       # 4096 entries: the reported ifIndex for a
                            #   frame tagged with that VLAN ID, 0 for
                            #   if_in; NULL when no tag changes it
    uint64_t next_flow_id
    uint64_t *flow_ids      # shared by every cache of an engine, so flowId
                            #   is unique across threads; NULL: next_flow_id
    uint64_t seed
    # Storage, allocated once.
    uint8_t *slab
    uint64_t *slots         # (hash << 32) | (index + 1); 0 is empty
    uint32_t slot_mask
    uint32_t free_head
    uint32_t used
    nf_list idle
    nf_list end
    nf_list active
    int64_t now             # the expiry clock; it never goes back
    int64_t export_offset   # export time = now + this (wall clock less
                            #   the expiry clock; 0 when reading a file)
    int64_t ts_origin       # the first packet's time, ns
    uint8_t has_origin
    nf_sink sink
    void *sink_ctx
    nf_stats stats

# Records kept for Python (FlowCache.take): each is the export clock, the
# reason and a copy of the entry.
cdef struct nf_collector:
    uint8_t *buf
    size_t length
    size_t capacity
    size_t record_size
    uint64_t lost

# The cache's sink: records go to every writer (the encoders), and to the
# collector when the cache keeps them.
cdef struct nf_fanout:
    nf_collector *collector
    bint collect
    void **writers          # nf_writer *, see export.pxd
    int n_writers


cdef class FlowCache:
    cdef:
        nf_cache c
        nf_collector out
        nf_fanout fan
        readonly tuple writers
        object _observation_point
        readonly tuple match
        readonly tuple collect
        tuple _key_specs
        tuple _first_specs
        tuple _fields
        dict _key_at
        dict _first_at
        object _uptime_base
        object _flow_ids
    cdef list _format(self, const uint8_t *buf, size_t count, size_t stride,
                      int64_t clock)
    cdef dict _record(self, nf_entry *e, uint8_t reason, int64_t clock)


cdef class FlowIds:
    cdef uint64_t next


cdef nf_entry *nf_cache_entry(nf_cache *c, uint32_t index) noexcept nogil
cdef void nf_cache_offer(nf_cache *c, int result, const nf_pkt *pkt,
                         int64_t ts, int64_t clock) noexcept nogil
cdef void nf_cache_expire(nf_cache *c, int64_t clock) noexcept nogil
cdef void nf_cache_flush(nf_cache *c, uint8_t reason) noexcept nogil
cdef void nf_cache_flush_writers(nf_cache *c) noexcept nogil
cdef uint32_t nf_cache_copy(nf_cache *c, uint32_t cursor, uint32_t limit,
                            uint8_t *out, uint32_t *count) noexcept nogil
