# cython: language_level=3
# Copyright (c) 2026 Riverbed Technology, Inc.
#
# This software is licensed under the terms and conditions of the MIT License
# accompanying the software ("License").  This software is distributed "AS IS"
# as set forth in the License.

"""The record encoder: NetFlow v5, v9 and IPFIX messages straight from
flow cache entries. See export.pyx."""

from libc.stdint cimport int64_t, uint8_t, uint16_t, uint32_t, uint64_t

from packets.nfengine.cache cimport nf_cache, nf_entry

cdef extern from "<pthread.h>" nogil:
    ctypedef struct pthread_mutex_t:
        pass
    int pthread_mutex_init(pthread_mutex_t *, const void *)
    int pthread_mutex_destroy(pthread_mutex_t *)
    int pthread_mutex_lock(pthread_mutex_t *)
    int pthread_mutex_unlock(pthread_mutex_t *)

# Delivers one finished message. Returns 0 when it was sent, -1 when not.
ctypedef int (*nf_send_fn)(void *ctx, const uint8_t *data,
                           uint32_t length) noexcept nogil

# One export stream: one collector and one observation domain. Shared by
# every writer (every capture thread) that exports to it, so the counters
# are updated atomically, and a message takes its sequence number and is
# sent under `lock`, so messages leave in sequence order.
cdef struct nf_stream:
    pthread_mutex_t lock        # held for claim-and-send, once per message
    uint32_t sequence           # v9: messages; IPFIX: data records; v5:
                                #   flows (RFC 3954 5.1, RFC 7011 3.1)
    uint32_t domain_id          # v9 source ID / IPFIX observation domain
    uint8_t version             # 5, 9 or 10
    uint8_t engine_type         # v5 header
    uint8_t engine_id
    uint32_t max_length         # largest message, from the path MTU
    int64_t uptime_base         # sysUpTime 0, ns since the Unix epoch
    uint8_t has_uptime_base     #   (0: each cache's first packet)
    # Counters, for the options records (40-42, 166-168).
    uint64_t messages
    uint64_t records
    uint64_t octets
    uint64_t not_sent_flows
    uint64_t not_sent_packets
    uint64_t not_sent_octets
    int64_t first_drop          # ns, 0 until something is dropped
    int64_t last_drop
    nf_send_fn send
    void *send_ctx

# How a record field is written. All values go out in network byte order.
cdef enum:
    NF_OP_ZERO = 0              # `width` zero bytes
    NF_OP_COPY = 1              # big-endian bytes at entry offset `src`,
                                #   `aux` long; the low `width` of them
    NF_OP_UINT = 2              # native unsigned of `aux` bytes at `src`
    NF_OP_REASON = 3            # flowEndReason
    NF_OP_SYSUPTIME = 4         # u32 ms since sysUpTime 0; `src` is the
                                #   ts_first or ts_last offset
    NF_OP_SECONDS = 5
    NF_OP_MILLISECONDS = 6
    NF_OP_NTP_US = 7            # dateTimeMicroseconds (RFC 7011 6.1.9)
    NF_OP_NTP_NS = 8            # dateTimeNanoseconds
    NF_OP_DELTA_US = 9          # microseconds before the export time
    NF_OP_CONST = 10            # `width` bytes at `src` of the constants
    NF_OP_V5_DPORT = 11         # the destination port, or for ICMP the
                                #   type * 256 + code at `aux`, by the
                                #   protocol at `aux2`

# A value too large for its width (a reduced-size field) is sent as the
# largest value the width holds, or, for interface indexes, as 0.
cdef enum:
    NF_FIT_SATURATE = 0
    NF_FIT_ZERO = 1
    NF_FIT_LOW = 2              # keep the low-order bytes (IANA 6:
                                #   tcpControlBits in one byte)

cdef enum:
    NF_MAX_OPS = 128

cdef struct nf_wop:
    uint8_t kind
    uint8_t fit
    uint16_t width
    uint16_t src
    uint16_t aux
    uint16_t aux2

# One capture thread's view of one export stream: its message buffer and
# its own template refresh. Owned by one thread; only `stream` is shared.
cdef struct nf_writer:
    nf_stream *stream
    nf_cache *cache
    uint16_t template_id
    uint16_t record_length
    uint16_t n_ops
    nf_wop ops[NF_MAX_OPS]
    const uint8_t *templates    # the template set, ready to send
    uint32_t templates_length
    uint16_t template_count     # records in it (v9 counts them)
    const uint8_t *consts
    int64_t template_timeout    # ns; resend the templates this often
    uint32_t template_packets   # v9: and every this many messages (0: no)
    int64_t template_sent       # export time they were last sent
    uint32_t messages_since_template
    uint8_t started
    uint8_t *buf                # the message being built
    uint32_t length
    uint32_t set_start          # offset of the open data set, 0 for none
    uint32_t data_records       # in the message being built
    uint32_t all_records        #   and with templates (v9's count)
    uint64_t pending_packets    # in its data records, for notSent* if the
    uint64_t pending_octets     #   send fails
    int64_t pending_time        # export time of the message being built
    # This writer's own totals, per metering process (the monitor).
    uint64_t messages
    uint64_t records
    uint64_t octets

# A stream with a destination sends each message as one UDP datagram on one
# socket, shared by every writer, so the collector sees one source port
# (one transport session). sendto() on one socket from several threads is
# safe: the kernel sends each datagram whole.
cdef struct nf_udp:
    int fd
    uint8_t addr[28]            # struct sockaddr_in or sockaddr_in6
    uint32_t addrlen
    uint64_t errors             # failed sends
    int last_errno

# A stream without a destination keeps the messages it is given, for
# take() (tests and the offline driver). One thread only.
cdef struct nf_outbox:
    uint8_t *buf
    size_t length
    size_t capacity
    uint32_t fail_next          # tests: refuse this many sends
    uint64_t lost               # out of memory


cdef class ExportStream:
    cdef:
        nf_stream s
        nf_outbox box
        nf_udp udp
        object _sock
        readonly object destination
        readonly object ids
        readonly int version
        readonly long long domain_id
        readonly object exporting_process_id
        readonly object exporter_address
        readonly double template_timeout
        readonly int template_packets


cdef class Writer:
    cdef:
        nf_writer w
        readonly ExportStream stream
        readonly tuple layout
        readonly int template_id
        bytes _consts
        bytes _templates
        set keys
    cdef int setup(self, ExportStream stream, nf_cache *c, list fields,
                   dict at, dict entry_at, set keys,
                   object observation_point) except -1


cdef void nf_writer_add(nf_writer *w, nf_entry *e, uint8_t reason,
                        int64_t export_time) noexcept nogil
cdef void nf_writer_flush(nf_writer *w, int64_t export_time) noexcept nogil
