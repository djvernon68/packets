# Copyright (c) 2026 Riverbed Technology, Inc.
#
# This software is licensed under the terms and conditions of the MIT License
# accompanying the software ("License").  This software is distributed "AS IS"
# as set forth in the License.

"""A running flow monitor (Linux): one flow record, its export streams, and
one capture thread per attached interface.

This is the runtime the configuration layer drives: it knows nothing of
the configuration document, and takes its settings as arguments. Each
interface gets its own flow cache, so each flow belongs to one thread and
the threads share nothing writable but the export streams' sequence
numbers and counters (atomic) and the flowId counter (atomic, one add per
new flow).

Starting is all or nothing: every handle is opened, and inbound-only
capture set on it, before any thread starts; if one fails, every handle
opened so far is closed and the error raised.
"""

import logging
import threading
import time

from packets.nfengine import links as _links
from packets.nfengine.cache import FlowCache, FlowIds
from packets.nfengine.capture import Capture, CaptureError
from packets.nfengine.export import ExportStream
from packets.nfengine.records import OPTIONS

log = logging.getLogger('packets.nfengine')

#: Options records a monitor can send, with their default interval (s).
OPTION_KINDS = tuple(OPTIONS)
DEFAULT_OPTION_INTERVAL = 600


class Monitor:
    """One flow monitor.

    :param match, collect: the flow record (see :class:`FlowCache`).
    :param interfaces: the interfaces to capture on, by name.
    :param ip_version: 4 (``ip flow monitor``) or 6 (``ipv6 flow
        monitor``).
    :param exporters: :class:`ExportStream` objects, normally with a
        ``destination``.
    :param bpf: an optional capture filter, applied to every handle.
    :param options: {options kind: interval in seconds} to send on every
        stream whose version has that kind (see ``records.OPTIONS``).
    :param metering_process_id: this monitor's ``meteringProcessId``.
    :param flow_ids: a :class:`FlowIds` shared with the engine's other
        monitors; by default the monitor has its own.
    :param entries, inactive, active, end_delay: cache settings, per
        interface.
    :param snaplen, buffer_size, promisc, timeout_ms, scan_interval: capture
        settings (see :class:`Capture`).
    :param observation_point_id: for ``observationPointId``.
    :param cpus: {interface: CPU} to pin capture threads (API rule 4).
    """

    def __init__(self, match, collect=(), *, interfaces, ip_version=4,
                 exporters=(), bpf=None, options=None,
                 metering_process_id=1, flow_ids=None, entries=65536,
                 inactive=15, active=1800, end_delay=1,
                 observation_point_id=None, snaplen=256,
                 buffer_size=64 << 20, promisc=True, timeout_ms=50,
                 scan_interval=0.1, cpus=None):
        interfaces = list(interfaces)
        if not interfaces:
            raise ValueError('a monitor needs at least one interface')
        if len(set(interfaces)) != len(interfaces):
            raise ValueError('an interface is listed twice')
        if 'all' in interfaces:
            raise ValueError("'all' is not supported yet")
        if ip_version not in (4, 6):
            raise ValueError('ip_version must be 4 or 6')
        for stream in exporters:
            if not isinstance(stream, ExportStream):
                raise TypeError('exporters must be ExportStream objects')
        self.options = {}
        for kind, interval in (options or {}).items():
            if kind not in OPTIONS:
                raise ValueError('unknown options record %r' % (kind,))
            if interval is None:
                interval = DEFAULT_OPTION_INTERVAL
            if interval <= 0:
                raise ValueError('options interval must be positive')
            self.options[kind] = float(interval)
        if 'exporting-reliability' in self.options:
            for stream in exporters:
                if (stream.version == 10 and
                        stream.exporting_process_id is None):
                    raise ValueError('exporting-reliability needs the '
                                     "stream's exporting_process_id")
        self.match = tuple(match)
        self.collect = tuple(collect)
        self.interfaces = interfaces
        self.ip_version = ip_version
        self.exporters = tuple(exporters)
        self.bpf = bpf
        self.metering_process_id = metering_process_id
        self.flow_ids = flow_ids if flow_ids is not None else FlowIds()
        self._cache_args = dict(
            entries=entries, inactive=inactive, active=active,
            end_delay=end_delay, observation_point_id=observation_point_id)
        self._capture_args = dict(
            snaplen=snaplen, buffer_size=buffer_size, promisc=promisc,
            timeout_ms=timeout_ms, scan_interval=scan_interval)
        # Check the record now, with no capture: the same errors as start.
        FlowCache(match, collect, entries=1, ip_version=ip_version,
                  exporters=self.exporters, keep=False,
                  observation_point_id=observation_point_id)
        self.cpus = dict(cpus or {})
        for name in self.cpus:
            if name not in interfaces:
                raise ValueError('cpus names %r, which is not captured' %
                                 (name,))
        self.captures = {}
        self.warnings = []
        self.interface_info = {}
        self.started = None
        self._stop_options = threading.Event()
        self._options_thread = None

    # ------------------------------------------------------------ running

    def start(self):
        """Open every handle, then start every thread. Returns once every
        capture is running, or raises with the reason."""
        if self.captures:
            raise ValueError('already started')
        table = _links.links()
        for name in self.interfaces:
            _links.by_name(table, name)         # ValueError: no such one
        both = _links.overlaps(table, self.interfaces)
        if both:
            raise ValueError(
                'interfaces %s and %s carry the same packets; capturing '
                'both would count them twice' % both[0])
        self.started = time.time_ns()
        for stream in self.exporters:
            stream.set_uptime_base(self.started)
        captures = {}
        try:
            for name in self.interfaces:
                base, vlans = _links.reported_interfaces(table, name)
                vlan_filter = _links.feature(name, 'rx-vlan-filter')
                self.interface_info[name] = {
                    'ifindex': _links.by_name(table, name).index,
                    'reported': base, 'vlans': dict(vlans),
                    'rx_vlan_filter': vlan_filter}
                if vlan_filter and vlan_filter['active']:
                    # Frames for VLANs with no subinterface may be dropped
                    # by the NIC before capture (a monitor on a trunk).
                    log.info('%s: rx-vlan-filter is on', name)
                cache = FlowCache(
                    self.match, self.collect, ip_version=self.ip_version,
                    exporters=self.exporters, keep=False,
                    ingress_interface=base, vlan_interfaces=vlans or None,
                    flow_ids=self.flow_ids, **self._cache_args)
                capture = Capture(cache, name, ip_version=self.ip_version,
                                  bpf=self.bpf, cpu=self.cpus.get(name),
                                  **self._capture_args)
                capture.open()
                captures[name] = capture
                for warning in capture.warnings:
                    self.warnings.append('%s: %s' % (name, warning))
        except BaseException:
            for capture in captures.values():
                capture.stop()
            raise
        for name, capture in captures.items():
            capture.start()
            log.info('%s: capturing, filter %r', name, capture.filter)
        self.captures = captures
        if self.options:
            self._stop_options.clear()
            self._options_thread = threading.Thread(
                target=self._options_loop, name='nfengine-options',
                daemon=True)
            self._options_thread.start()

    def stop(self, timeout=10):
        """Stop every thread; each exports what its cache still holds."""
        if self._options_thread is not None:
            self._stop_options.set()
            self._options_thread.join(timeout)
            self._options_thread = None
        errors = []
        for capture in self.captures.values():
            try:
                capture.stop(timeout)
            except Exception as exc:        # stop the others regardless
                errors.append(exc)
        if errors:
            raise errors[0]

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc):
        self.stop()

    # ------------------------------------------------------------ reading

    def stats(self):
        """Counters: per interface (capture thread and cache), and per
        export stream. Read without locks (API rule 1)."""
        out = {'interfaces': {}, 'exporters': []}
        for name, capture in self.captures.items():
            item = capture.stats
            item['running'] = capture.running
            item['error'] = capture.error
            out['interfaces'][name] = item
        for stream in self.exporters:
            item = stream.stats
            item['destination'] = stream.destination
            item['version'] = stream.version
            out['exporters'].append(item)
        return out

    def cache_page(self, interface, cursor=0, count=1000):
        """One page of an interface's cache (API rule 2)."""
        return self._capture(interface).page(cursor, count)

    def clear(self, interface=None):
        """Export and empty one interface's cache, or all (API rule 3)."""
        names = [interface] if interface is not None else list(self.captures)
        for name in names:
            self._capture(name).clear()

    def _capture(self, name):
        try:
            return self.captures[name]
        except KeyError:
            raise ValueError('%r is not captured by this monitor' %
                             (name,)) from None

    # ------------------------------------------------------------ options

    def _options_loop(self):
        due = {kind: 0.0 for kind in self.options}
        while not self._stop_options.is_set():
            now = time.monotonic()
            kinds = [kind for kind, when in due.items() if when <= now]
            if kinds:
                try:
                    self.send_options(kinds)
                except Exception:           # keep the loop alive
                    log.exception('sending options records')
                for kind in kinds:
                    due[kind] = now + self.options[kind]
            self._stop_options.wait(max(0.0, min(due.values()) -
                                        time.monotonic()))

    def send_options(self, kinds=None):
        """Send the options records (all configured kinds by default) on
        every stream whose version has them. Returns messages sent."""
        kinds = list(self.options) if kinds is None else kinds
        now = time.time_ns()
        sent = 0
        for stream in self.exporters:
            for kind in kinds:
                if stream.version not in OPTIONS[kind]:
                    continue
                rows = self._option_rows(kind, stream)
                if rows:
                    sent += stream.send_options(kind, rows, now)
        return sent

    def _option_rows(self, kind, stream):
        if kind == 'metering-statistics':
            st = stream.stats
            return [{'meteringProcessId': self.metering_process_id,
                     'exportedMessageTotalCount': st['messages'],
                     'exportedFlowRecordTotalCount': st['records'],
                     'exportedOctetTotalCount': st['octets']}]
        if kind == 'metering-reliability':
            ignored = 0
            first = last = None
            for capture in self.captures.values():
                st = capture.stats
                ignored += st['kernel_dropped']
                if st['first_drop']:
                    first = min(first or st['first_drop'], st['first_drop'])
                    last = max(last or 0, st['last_drop'])
            return [{'meteringProcessId': self.metering_process_id,
                     'ignoredPacketTotalCount': ignored,
                     'firstIgnored': first, 'lastIgnored': last}]
        if kind == 'exporting-reliability':
            st = stream.stats
            return [{'exportingProcessId': stream.exporting_process_id,
                     'notSentFlowTotalCount': st['not_sent_flows'],
                     'notSentPacketTotalCount': st['not_sent_packets'],
                     'notSentOctetTotalCount': st['not_sent_octets'],
                     'firstDropped': st['first_drop'],
                     'lastDropped': st['last_drop']}]
        if kind == 'flow-keys':
            rows = {}
            for capture in self.captures.values():
                for writer in capture.cache.writers:
                    if writer.stream is stream:
                        row = writer.flow_keys()
                        rows[row['templateId']] = row
            return list(rows.values())
        if kind == 'interface-table':
            return [{'ingressInterface': link.index,
                     'interfaceName': link.name,
                     'interfaceDescription': link.alias}
                    for link in sorted(_links.links().values(),
                                       key=lambda link: link.index)
                    if not link.loopback]
        raise ValueError(kind)
