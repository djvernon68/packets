# cython: language_level=3
# Copyright (c) 2026 Riverbed Technology, Inc.
#
# This software is licensed under the terms and conditions of the MIT License
# accompanying the software ("License").  This software is distributed "AS IS"
# as set forth in the License.

"""Live capture (Linux): one thread per interface, in C without the GIL.

A :class:`Capture` owns one libpcap handle on one interface and one flow
cache (with its writers, one per export stream). Its thread runs a loop
that never takes the GIL:

- **Packets.** The handle is non-blocking; the loop drains it a batch at a
  time with ``pcap_dispatch``, each packet going through the extractor
  into the cache. The expiry clock is ``CLOCK_MONOTONIC``, read once per
  batch (answer 17); record times are the packets' own timestamps, at
  nanosecond precision where libpcap gives it.
- **Expiry.** Every ``scan_interval`` the loop runs an expiry pass and
  flushes the writers, which send over UDP from the same thread. The
  export time is the wall clock: the cache's ``export_offset`` (wall less
  monotonic) is refreshed at every pass, so a clock step shows in record
  times but never mass-expires the cache.
- **Waiting.** With nothing to read the loop sleeps in ``poll()`` on the
  capture descriptor and an eventfd, until the next pass is due or it is
  woken.
- **Requests** (the opt-in API's rules 1-3). Nothing outside the thread
  touches the flow table. A cache page or a clear is posted to a one-slot
  mailbox and the eventfd is written; the loop serves it between batches
  (a page is a copy of at most ``count`` entries) and answers on a second
  eventfd. Counters are written only by the thread and read without locks.

**Inbound only** (no-double-counting rule 1): if
``pcap_setdirection(PCAP_D_IN)`` fails, the capture refuses to open; it
never falls back to both directions. **Address family:** a monitor's
handle carries the kernel filter ``ip`` or ``ip6``, combined with the
user's filter as ``(ip) and (filter)``, so an IPv4 and an IPv6 monitor on
one interface never see the same packet.
"""

import os
import select
import threading

from libc.errno cimport errno
from libc.stdint cimport int64_t, uint8_t, uint32_t, uint64_t
from libc.string cimport memset
from posix.time cimport timeval
from posix.unistd cimport close, read, write

from packets.nfengine.cache cimport (
    NF_END_FORCED, NF_NIL, FlowCache, nf_cache, nf_cache_copy,
    nf_cache_expire, nf_cache_flush, nf_cache_flush_writers, nf_cache_offer)
from packets.nfengine.extract cimport nf_extract_ether, nf_pkt


cdef extern from "<pcap.h>" nogil:
    ctypedef struct pcap_t:
        pass
    struct pcap_pkthdr:
        timeval ts
        unsigned int caplen
        unsigned int len
    struct bpf_program:
        pass
    struct pcap_stat:
        unsigned int ps_recv
        unsigned int ps_drop
        unsigned int ps_ifdrop
    ctypedef enum pcap_direction_t:
        PCAP_D_INOUT
        PCAP_D_IN
        PCAP_D_OUT
    ctypedef void (*pcap_handler)(unsigned char *, const pcap_pkthdr *,
                                  const unsigned char *)
    pcap_t *pcap_create(const char *, char *)
    int pcap_set_snaplen(pcap_t *, int)
    int pcap_set_promisc(pcap_t *, int)
    int pcap_set_timeout(pcap_t *, int)
    int pcap_set_buffer_size(pcap_t *, int)
    int pcap_set_tstamp_precision(pcap_t *, int)
    int pcap_activate(pcap_t *)
    int pcap_setdirection(pcap_t *, pcap_direction_t)
    int pcap_datalink(pcap_t *)
    int pcap_compile(pcap_t *, bpf_program *, const char *, int,
                     unsigned int)
    int pcap_setfilter(pcap_t *, bpf_program *)
    void pcap_freecode(bpf_program *)
    int pcap_setnonblock(pcap_t *, int, char *)
    int pcap_get_selectable_fd(pcap_t *)
    int pcap_dispatch(pcap_t *, int, pcap_handler, unsigned char *)
    int pcap_stats(pcap_t *, pcap_stat *)
    char *pcap_geterr(pcap_t *)
    const char *pcap_statustostr(int)
    void pcap_close(pcap_t *)
    int PCAP_ERROR
    int PCAP_ERROR_PERM_DENIED
    int PCAP_ERROR_PROMISC_PERM_DENIED
    int PCAP_ERROR_NO_SUCH_DEVICE
    int PCAP_ERROR_TSTAMP_PRECISION_NOTSUP
    int PCAP_TSTAMP_PRECISION_NANO
    unsigned int PCAP_NETMASK_UNKNOWN
    int PCAP_ERRBUF_SIZE


cdef extern from "<time.h>" nogil:
    ctypedef int clockid_t
    struct timespec:
        long tv_sec
        long tv_nsec
    int clock_gettime(clockid_t, timespec *)
    clockid_t CLOCK_MONOTONIC
    clockid_t CLOCK_REALTIME


cdef extern from "<poll.h>" nogil:
    struct pollfd:
        int fd
        short events
        short revents
    int poll(pollfd *, unsigned long, int)
    short POLLIN


cdef extern from "<sys/eventfd.h>" nogil:
    int eventfd(unsigned int, int)
    int EFD_NONBLOCK
    int EFD_CLOEXEC


cdef extern from *:
    """
    static inline int nf_load_acquire(int *p) {
        return __atomic_load_n(p, __ATOMIC_ACQUIRE);
    }
    static inline void nf_store_release(int *p, int v) {
        __atomic_store_n(p, v, __ATOMIC_RELEASE);
    }
    """
    int nf_load_acquire(int *p) nogil
    void nf_store_release(int *p, int v) nogil


# Packets per pcap_dispatch call: the mailbox and the expiry clock are
# looked at between batches, so this bounds how long a request waits.
cdef enum:
    _BATCH = 512
    _DLT_EN10MB = 1

# Mailbox states and requests.
cdef enum:
    _IDLE = 0
    _POSTED = 1
    _DONE = 2
    _REQ_PAGE = 1
    _REQ_CLEAR = 2


# Counters written only by the capture thread; read by others without a
# lock (aligned 64-bit loads; a reader may see a value one batch old).
cdef struct nf_capture_stats:
    uint64_t batches            # pcap_dispatch calls that returned packets
    uint64_t wakeups            # returns from poll()
    uint64_t scans              # expiry passes
    uint64_t requests           # mailbox requests served
    uint64_t kernel_received    # libpcap's ps_recv, ps_drop, ps_ifdrop,
    uint64_t kernel_dropped     #   widened to 64 bits
    uint64_t interface_dropped
    int64_t first_drop          # wall clock ns of the poll that first and
    int64_t last_drop           #   last saw kernel_dropped grow, or 0
    uint32_t last_recv          # libpcap's last 32-bit values
    uint32_t last_drop32
    uint32_t last_ifdrop
    int error                   # the pcap error that ended the loop, or 0


cdef struct nf_capture:
    pcap_t *handle
    nf_cache *cache
    nf_pkt pkt
    int64_t clock               # CLOCK_MONOTONIC, ns, read once per batch
    int64_t ts_scale            # tv_usec units: 1 (ns) or 1000 (us)
    int64_t scan_ns
    int64_t next_scan
    int64_t stats_ns
    int64_t next_stats
    int pcap_fd
    int wake_fd                 # written to wake the loop
    int reply_fd                # written by the loop when a request is done
    int stop
    int req_state
    int req_kind
    uint32_t req_cursor
    uint32_t req_limit
    uint32_t req_count
    uint32_t req_next
    uint8_t *req_buf
    nf_capture_stats st


cdef inline int64_t _now(clockid_t clock) noexcept nogil:
    cdef timespec t
    clock_gettime(clock, &t)
    return (<int64_t>t.tv_sec) * 1000000000 + t.tv_nsec


cdef void _on_packet(unsigned char *user, const pcap_pkthdr *h,
                     const unsigned char *data) noexcept nogil:
    cdef:
        nf_capture *cap = <nf_capture *>user
        int64_t ts = ((<int64_t>h.ts.tv_sec) * 1000000000 +
                      (<int64_t>h.ts.tv_usec) * cap.ts_scale)
        int result = nf_extract_ether(data, h.caplen, h.len, &cap.pkt)
    nf_cache_offer(cap.cache, result, &cap.pkt, ts, cap.clock)


cdef void _poll_stats(nf_capture *cap) noexcept nogil:
    cdef:
        pcap_stat ps
        uint32_t grew
    if pcap_stats(cap.handle, &ps) != 0:
        return
    # libpcap's counters are 32 bits and wrap; the differences do not.
    cap.st.kernel_received += <uint32_t>(ps.ps_recv - cap.st.last_recv)
    grew = <uint32_t>(ps.ps_drop - cap.st.last_drop32)
    cap.st.kernel_dropped += grew
    cap.st.interface_dropped += <uint32_t>(ps.ps_ifdrop -
                                           cap.st.last_ifdrop)
    cap.st.last_recv = ps.ps_recv
    cap.st.last_drop32 = ps.ps_drop
    cap.st.last_ifdrop = ps.ps_ifdrop
    if grew:
        cap.st.last_drop = _now(CLOCK_REALTIME)
        if not cap.st.first_drop:
            cap.st.first_drop = cap.st.last_drop


cdef void _scan(nf_capture *cap) noexcept nogil:
    cdef int64_t now = _now(CLOCK_MONOTONIC)
    cap.cache.export_offset = _now(CLOCK_REALTIME) - now
    nf_cache_expire(cap.cache, now)
    nf_cache_flush_writers(cap.cache)
    cap.st.scans += 1
    cap.next_scan = now + cap.scan_ns
    if now >= cap.next_stats:
        _poll_stats(cap)
        cap.next_stats = now + cap.stats_ns


cdef void _serve(nf_capture *cap) noexcept nogil:
    """Between batches: answer a posted request, and run the expiry pass
    when it is due."""
    cdef uint64_t one = 1
    if nf_load_acquire(&cap.req_state) == _POSTED:
        if cap.req_kind == _REQ_PAGE:
            cap.req_next = nf_cache_copy(cap.cache, cap.req_cursor,
                                         cap.req_limit, cap.req_buf,
                                         &cap.req_count)
        elif cap.req_kind == _REQ_CLEAR:
            cap.cache.export_offset = (_now(CLOCK_REALTIME) -
                                       _now(CLOCK_MONOTONIC))
            nf_cache_flush(cap.cache, NF_END_FORCED)
            nf_cache_flush_writers(cap.cache)
        cap.st.requests += 1
        nf_store_release(&cap.req_state, _DONE)
        if write(cap.reply_fd, &one, 8) < 0:
            pass                # the waiter also polls the state
    if cap.clock >= cap.next_scan:
        _scan(cap)


cdef void _loop(nf_capture *cap) noexcept nogil:
    cdef:
        pollfd fds[2]
        int rc
        int64_t wait
        uint64_t drain
    fds[0].fd = cap.pcap_fd
    fds[0].events = POLLIN
    fds[1].fd = cap.wake_fd
    fds[1].events = POLLIN
    cap.clock = _now(CLOCK_MONOTONIC)
    cap.cache.export_offset = _now(CLOCK_REALTIME) - cap.clock
    cap.next_scan = cap.clock + cap.scan_ns
    cap.next_stats = cap.clock
    while not nf_load_acquire(&cap.stop):
        # Drain the handle a batch at a time.
        while True:
            cap.clock = _now(CLOCK_MONOTONIC)
            rc = pcap_dispatch(cap.handle, _BATCH, _on_packet,
                               <unsigned char *>cap)
            if rc < 0:
                cap.st.error = rc
                nf_store_release(&cap.stop, 1)
                break
            if rc == 0:
                break
            cap.st.batches += 1
            _serve(cap)
            if nf_load_acquire(&cap.stop):
                break
        cap.clock = _now(CLOCK_MONOTONIC)
        _serve(cap)
        if nf_load_acquire(&cap.stop):
            break
        wait = (cap.next_scan - _now(CLOCK_MONOTONIC)) // 1000000 + 1
        if wait < 0:
            wait = 0
        rc = poll(fds, 2, <int>wait)
        cap.st.wakeups += 1
        if rc > 0 and fds[1].revents:
            if read(cap.wake_fd, &drain, 8) < 0:
                pass
    # Stopping: every flow still cached is exported, as a forced end.
    cap.cache.export_offset = _now(CLOCK_REALTIME) - _now(CLOCK_MONOTONIC)
    nf_cache_flush(cap.cache, NF_END_FORCED)
    nf_cache_flush_writers(cap.cache)
    _poll_stats(cap)


def _filter(ip_version, bpf):
    """The kernel filter for a monitor's handle: its address family,
    combined with the user's expression."""
    family = {4: 'ip', 6: 'ip6', 0: 'ip or ip6'}[ip_version]
    if bpf:
        return '(%s) and (%s)' % (family, bpf)
    return family


class CaptureError(OSError):
    """A capture handle could not be opened as nfengine needs it."""


cdef class Capture:
    """One capture thread: one interface, one flow cache.

    :param cache: the thread's FlowCache, made with ``keep=False`` and the
        interface's reported ifIndex table.
    :param interface: the device name.
    :param ip_version: 4 or 6: the family the cache meters (``ip`` /
        ``ipv6 flow monitor``); the handle's kernel filter.
    :param bpf: the user's capture filter, or None.
    :param snaplen: bytes captured per packet. Only headers are read, and
        byte counts come from the IP length field, so 256 is plenty.
    :param buffer_size: the kernel ring, bytes.
    :param promisc: put the interface in promiscuous mode.
    :param timeout_ms: how long the kernel holds a part-filled ring block.
    :param scan_interval: seconds between expiry passes.
    :param stats_interval: seconds between reads of libpcap's counters.
    :param cpu: pin the thread to this CPU (API rule 4: capture threads on
        their own cores, the API and control code elsewhere).

    :meth:`open` sets the handle up (raising :class:`CaptureError` with the
    reason), :meth:`start` starts the thread and :meth:`stop` ends it,
    exporting every flow still cached.
    """
    cdef:
        nf_capture cap
        readonly FlowCache cache
        readonly str interface
        readonly int ip_version
        readonly object bpf
        readonly str filter
        readonly list warnings
        int snaplen
        int buffer_size
        bint promisc
        int timeout_ms
        object _thread
        object _lock
        bytearray _req_buf
        object _error
        readonly object cpu
        public bint _refuse_direction     # tests: as if PCAP_D_IN failed

    def __cinit__(self):
        memset(&self.cap, 0, sizeof(nf_capture))
        self.cap.pcap_fd = -1
        self.cap.wake_fd = -1
        self.cap.reply_fd = -1

    def __init__(self, FlowCache cache not None, str interface, *,
                 int ip_version=4, bpf=None, int snaplen=256,
                 int buffer_size=64 << 20, bint promisc=True,
                 int timeout_ms=50, double scan_interval=0.1,
                 double stats_interval=1.0, cpu=None):
        if ip_version not in (0, 4, 6):
            raise ValueError('ip_version must be 4, 6 or 0')
        if cache.c.ip_version != ip_version:
            raise ValueError('the cache meters a different address family')
        if cache.fan.collect:
            raise ValueError('a live cache must not keep records '
                             '(keep=False)')
        if snaplen < 96 or buffer_size < 1 << 16 or timeout_ms < 1:
            raise ValueError('bad capture settings')
        if not 0 < scan_interval <= 10 or stats_interval <= 0:
            raise ValueError('bad scan or stats interval')
        self.cache = cache
        self.interface = interface
        self.ip_version = ip_version
        self.bpf = bpf
        self.filter = _filter(ip_version, bpf)
        self.warnings = []
        self.snaplen = snaplen
        self.buffer_size = buffer_size
        self.promisc = promisc
        self.timeout_ms = timeout_ms
        self.cap.cache = &cache.c
        self.cap.scan_ns = <int64_t>(scan_interval * 1e9)
        self.cap.stats_ns = <int64_t>(stats_interval * 1e9)
        self.cap.ts_scale = 1
        self._lock = threading.Lock()
        if cpu is not None and cpu not in os.sched_getaffinity(0):
            raise ValueError('CPU %r is not available to this process' %
                             (cpu,))
        self.cpu = cpu

    def __dealloc__(self):
        if self.cap.handle != NULL:
            pcap_close(self.cap.handle)
        if self.cap.wake_fd >= 0:
            close(self.cap.wake_fd)
        if self.cap.reply_fd >= 0:
            close(self.cap.reply_fd)

    cdef _fail(self, str what, int rc=0):
        cdef pcap_t *h = self.cap.handle
        if rc == PCAP_ERROR or rc == 0:
            detail = pcap_geterr(h).decode('utf-8', 'replace')
        else:
            detail = (<char *>pcap_statustostr(rc)).decode('utf-8',
                                                           'replace')
            extra = pcap_geterr(h).decode('utf-8', 'replace')
            if extra:
                detail += ': ' + extra
        if rc in (PCAP_ERROR_PERM_DENIED, PCAP_ERROR_PROMISC_PERM_DENIED):
            detail += ' (capture needs CAP_NET_RAW)'
        pcap_close(h)
        self.cap.handle = NULL
        raise CaptureError('%s: %s: %s' % (self.interface, what, detail))

    def open(self):
        """Open and set up the handle. Raises CaptureError if any step
        fails, including inbound-only capture (rule 1)."""
        cdef:
            char errbuf[512]
            pcap_t *h
            bpf_program prog
            int rc
            bytes name = self.interface.encode()
            bytes expr = self.filter.encode()
        if self.cap.handle != NULL:
            raise ValueError('already open')
        errbuf[0] = 0
        h = pcap_create(name, errbuf)
        if h == NULL:
            raise CaptureError('%s: %s' % (
                self.interface, (<char *>errbuf).decode('utf-8', 'replace')))
        self.cap.handle = h
        pcap_set_snaplen(h, self.snaplen)
        pcap_set_promisc(h, self.promisc)
        pcap_set_timeout(h, self.timeout_ms)
        pcap_set_buffer_size(h, self.buffer_size)
        if pcap_set_tstamp_precision(h, PCAP_TSTAMP_PRECISION_NANO) == 0:
            self.cap.ts_scale = 1
        else:
            self.cap.ts_scale = 1000
        rc = pcap_activate(h)
        if rc < 0:
            self._fail('cannot capture', rc)
        if rc > 0:
            self.warnings.append((<char *>pcap_statustostr(rc)).decode(
                'utf-8', 'replace'))
        if pcap_datalink(h) != _DLT_EN10MB:
            pcap_close(h)
            self.cap.handle = NULL
            raise CaptureError('%s: not an Ethernet interface' %
                               self.interface)
        # Rule 1: inbound only, or not at all.
        if self._refuse_direction or pcap_setdirection(h, PCAP_D_IN) != 0:
            self._fail('inbound-only capture is not available, and '
                       'capturing both directions would count forwarded '
                       'packets twice')
        if pcap_compile(h, &prog, expr, 1, PCAP_NETMASK_UNKNOWN) != 0:
            self._fail('bad capture filter %r' % self.filter)
        rc = pcap_setfilter(h, &prog)
        pcap_freecode(&prog)
        if rc != 0:
            self._fail('cannot set the capture filter')
        if pcap_setnonblock(h, 1, errbuf) != 0:
            self._fail('cannot make the handle non-blocking')
        self.cap.pcap_fd = pcap_get_selectable_fd(h)
        if self.cap.pcap_fd < 0:
            self._fail('no selectable descriptor')
        self.cap.wake_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)
        self.cap.reply_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)
        if self.cap.wake_fd < 0 or self.cap.reply_fd < 0:
            raise OSError(errno, os.strerror(errno))

    def start(self):
        """Start the capture thread (after :meth:`open`)."""
        if self.cap.handle == NULL:
            raise ValueError('not open')
        if self._thread is not None:
            raise ValueError('already started')
        self._thread = threading.Thread(
            target=self._main, name='nfengine-' + self.interface,
            daemon=True)
        self._thread.start()

    def _main(self):
        if self.cpu is not None:
            os.sched_setaffinity(0, {self.cpu})     # this thread only
        with nogil:
            _loop(&self.cap)

    @property
    def thread_id(self):
        """The capture thread's kernel thread ID, or None."""
        return None if self._thread is None else self._thread.native_id

    @property
    def running(self):
        return self._thread is not None and self._thread.is_alive()

    def _wake(self):
        cdef uint64_t one = 1
        if write(self.cap.wake_fd, &one, 8) < 0:
            raise OSError(errno, os.strerror(errno))

    def stop(self, timeout=None):
        """End the thread: every cached flow is exported (flowEndReason 4)
        and the writers flushed. Then the handle is closed."""
        if self._thread is not None:
            nf_store_release(&self.cap.stop, 1)
            self._wake()
            self._thread.join(timeout)
            if self._thread.is_alive():
                raise TimeoutError('%s: the capture thread did not stop' %
                                   self.interface)
        if self.cap.handle != NULL:
            if self.cap.st.error and self._error is None:
                self._error = pcap_geterr(self.cap.handle).decode(
                    'utf-8', 'replace')
            pcap_close(self.cap.handle)
            self.cap.handle = NULL
        self.cap.pcap_fd = -1

    @property
    def error(self):
        """Why the loop ended on its own (the interface went away, for
        one), or None."""
        if not self.cap.st.error:
            return None
        if self._error is None and self.cap.handle != NULL:
            return pcap_geterr(self.cap.handle).decode('utf-8', 'replace')
        return self._error

    @property
    def stats(self):
        """The thread's counters and its cache's, read without a lock."""
        cdef nf_capture_stats s = self.cap.st
        out = self.cache.stats
        out.pop('lost', None)
        out.update({
            'flows': len(self.cache),
            'batches': s.batches, 'wakeups': s.wakeups, 'scans': s.scans,
            'requests': s.requests,
            'kernel_received': s.kernel_received,
            'kernel_dropped': s.kernel_dropped,
            'interface_dropped': s.interface_dropped,
            'first_drop': s.first_drop or None,
            'last_drop': s.last_drop or None,
        })
        return out

    cdef int _request(self, int kind, uint32_t cursor,
                      uint32_t limit) except -1:
        """Post a request to the running thread and wait for its answer."""
        cdef uint64_t value
        self.cap.req_kind = kind
        self.cap.req_cursor = cursor
        self.cap.req_limit = limit
        self.cap.req_count = 0
        if kind == _REQ_PAGE:
            self.cap.req_buf = <uint8_t *><char *>self._req_buf
        nf_store_release(&self.cap.req_state, _POSTED)
        self._wake()
        while nf_load_acquire(&self.cap.req_state) != _DONE:
            if not self._thread.is_alive():
                # The loop ended without serving it; nothing reads the
                # buffer any more.
                self.cap.req_state = _IDLE
                raise RuntimeError('%s: the capture thread has stopped' %
                                   self.interface)
            select.select([self.cap.reply_fd], [], [], 0.5)
            if read(self.cap.reply_fd, &value, 8) < 0:
                pass            # EAGAIN: woken by the timeout
        return 0

    def page(self, cursor=0, int count=1000):
        """One page of the cache's flows: (records, next cursor), the
        cursor None at the end. While the thread runs, the copy is made by
        the thread between batches (API rule 2)."""
        cdef size_t size = self.cache.c.entry_size
        if count < 1 or count > 100000:
            raise ValueError('count must be between 1 and 100000')
        if cursor is None:
            return [], None
        with self._lock:
            if not self.running:
                return self.cache.entries(cursor, count)
            if cursor >= self.cache.c.capacity:
                return [], None
            self._req_buf = bytearray(size * count)
            self._request(_REQ_PAGE, cursor, count)
            records = self.cache._format(
                <uint8_t *><char *>self._req_buf, self.cap.req_count, size,
                self.cache.c.now)
            nxt = self.cap.req_next
            self.cap.req_state = _IDLE
            self._req_buf = None
        return records, None if nxt == NF_NIL else nxt

    def clear(self):
        """Export every cached flow (flowEndReason 4) and empty the cache,
        done by the thread (API rule 3)."""
        with self._lock:
            if not self.running:
                self.cache.flush()
                return
            self._request(_REQ_CLEAR, 0, 0)
            self.cap.req_state = _IDLE
