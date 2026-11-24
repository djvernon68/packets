# cython: language_level=3

# Copyright (c) 2019-2026 Riverbed Technology, Inc.
#
# This software is licensed under the terms and conditions of the MIT License
# accompanying the software ("License").  This software is distributed "AS IS"
# as set forth in the License.

from libc.stdint cimport uint16_t

from threading import Event
import re
import os
import time

from packets.core.inetpkt cimport PKT, Ethernet, IP, TCP, ICMP, \
    IGMP, UDP, ARP, MPLS, NullPkt, IP6, ICMP6, PQ_FRAME, PQ_TCP, PQ_UDP, \
    get_short_nibble
from packets.core.pcap cimport PCAPSocket, PCAPReader, \
    pcap_pkthdr_t, findalldevs, RAW_END

# The layer a row reads for a frame that did not decode at all. Every field
# of a NullPkt is None, so such a row carries only its frame fields.
cdef NullPkt _NO_LAYER = NullPkt()

# Regex to determine if the field matches a payload offset pattern.
offset_re = re.compile(r'^(udp|tcp)\.payload\.offset\[(\d*):(\d*)\]$')
NOT_FOUND = -1
ERRBUF_SIZE = 256

cdef enum:
    FIELD_DYNAMIC = 0
    FIELD_FRAME_TIME = 1
    FIELD_FRAME_LEN = 2
    FIELD_FRAME_CAPLEN = 3
    FIELD_ETH_SRC = 4
    FIELD_ETH_DST = 5
    FIELD_ETH_TYPE = 6
    FIELD_IP_SRC = 7
    FIELD_IP_DST = 8
    FIELD_IP_VERSION = 9
    FIELD_IP_HDR_LEN = 10
    FIELD_IP_LEN = 11
    FIELD_IP_TTL = 12
    FIELD_UDP_SRCPORT = 13
    FIELD_UDP_DSTPORT = 14
    FIELD_UDP_LENGTH = 15
    FIELD_UDP_CHECKSUM = 16
    FIELD_TCP_SRCPORT = 17
    FIELD_TCP_DSTPORT = 18
    FIELD_TCP_SEQ = 19
    FIELD_TCP_ACK = 20
    FIELD_TCP_HDR_LEN = 21
    FIELD_TCP_LEN = 22
    FIELD_TCP_FLAGS = 23
    FIELD_TCP_FLAGS_URG = 24
    FIELD_TCP_FLAGS_ACK = 25
    FIELD_TCP_FLAGS_PUSH = 26
    FIELD_TCP_FLAGS_RESET = 27
    FIELD_TCP_FLAGS_SYN = 28
    FIELD_TCP_FLAGS_FIN = 29
    FIELD_TCP_WINDOW_SIZE = 30
    FIELD_TCP_CHECKSUM = 31
    FIELD_TCP_URGENT_POINTER = 32
    FIELD_IPV6_VERSION = 33
    FIELD_IPV6_TCLASS = 34
    FIELD_IPV6_FLOW = 35
    FIELD_IPV6_PLEN = 36
    FIELD_IPV6_NXT = 37
    FIELD_IPV6_HLIM = 38
    FIELD_IPV6_SRC = 39
    FIELD_IPV6_DST = 40

known_fields = {
    'frame.time_epoch': FIELD_FRAME_TIME,
    'frame.len': FIELD_FRAME_LEN,
    'frame.caplen': FIELD_FRAME_CAPLEN,
    'eth.src': FIELD_ETH_SRC,
    'eth.dst': FIELD_ETH_DST,
    'eth.type': FIELD_ETH_TYPE,
    'ip.src': FIELD_IP_SRC,
    'ip.dst': FIELD_IP_DST,
    'ip.version': FIELD_IP_VERSION,
    'ip.hdr_len': FIELD_IP_HDR_LEN,
    'ip.len': FIELD_IP_LEN,
    'ip.ttl': FIELD_IP_TTL,
    'udp.srcport': FIELD_UDP_SRCPORT,
    'udp.dstport': FIELD_UDP_DSTPORT,
    'udp.length': FIELD_UDP_LENGTH,
    'udp.checksum': FIELD_UDP_CHECKSUM,
    'tcp.srcport': FIELD_TCP_SRCPORT,
    'tcp.dstport': FIELD_TCP_DSTPORT,
    'tcp.seq': FIELD_TCP_SEQ,
    'tcp.ack': FIELD_TCP_ACK,
    'tcp.hdr_len': FIELD_TCP_HDR_LEN,
    'tcp.len': FIELD_TCP_LEN,
    'tcp.flags': FIELD_TCP_FLAGS,
    'tcp.flags.urg': FIELD_TCP_FLAGS_URG,
    'tcp.flags.ack': FIELD_TCP_FLAGS_ACK,
    'tcp.flags.push': FIELD_TCP_FLAGS_PUSH,
    'tcp.flags.reset': FIELD_TCP_FLAGS_RESET,
    'tcp.flags.syn': FIELD_TCP_FLAGS_SYN,
    'tcp.flags.fin': FIELD_TCP_FLAGS_FIN,
    'tcp.window_size_value': FIELD_TCP_WINDOW_SIZE,
    'tcp.checksum': FIELD_TCP_CHECKSUM,
    'tcp.urgent_pointer': FIELD_TCP_URGENT_POINTER,
    'ipv6.version': FIELD_IPV6_VERSION,
    'ipv6.tclass': FIELD_IPV6_TCLASS,
    'ipv6.flow': FIELD_IPV6_FLOW,
    'ipv6.plen': FIELD_IPV6_PLEN,
    'ipv6.nxt': FIELD_IPV6_NXT,
    'ipv6.hlim': FIELD_IPV6_HLIM,
    'ipv6.src': FIELD_IPV6_SRC,
    'ipv6.dst': FIELD_IPV6_DST,
}
DEF ERRBUF_SZ = 256
# Length of the two payload offset field prefixes below. Those are the only
# field names whose full text is not known up front -- 'tcp.payload.offset'
# is followed by an [x:y] slice -- so they are the only ones matched on a
# prefix. Every other name is looked up whole: matching all of them on their
# first 18 characters used to be enough only by luck, and silently mapped a
# long name onto whichever layer had registered the same prefix first.
PLOAD_F_LEN = 18
PLOAD_FIELDS = ('tcp.payload.offset', 'udp.payload.offset')
# TCP and UDP register the offset field under its advertised placeholder
# name, which is what show_fields() lists and what the docs quote.
PLOAD_SUFFIX = '[x:y]'

cdef bint valid_dev(str dev):
    cdef:
        int fad_rval
        list devices = list()
        char errors[ERRBUF_SZ]
    fad_rval = findalldevs(devices, errors)
    if not fad_rval and dev.encode('utf-8') in devices:
        return 1
    return 0

cdef bint valid_file(str file):
    try:
        if not os.path.exists(file):
           return 0
        elif not os.path.isfile(file):
            return 0
        elif not os.access(file, os.R_OK):
            return 0
        else:
            return 1
    except (TypeError, ValueError, OSError):
        return 0


cdef class Frame:
    # __init__ rather than __cinit__ so that PcapQuery can allocate one with
    # Frame.__new__(Frame) and store the header struct straight into it.
    def __init__(self, ts, hdr):
        self.ts = ts
        self.hdr = hdr

    cpdef object get_field_val(self, str field):
        if field == 'frame.time_epoch':
            return self.ts
        elif field == 'frame.len':
            return self.hdr.len
        elif field == 'frame.caplen':
            return self.hdr.caplen
        else:
            return None

    @classmethod
    def query_info(cls):
        return (PQ_FRAME,
                ('frame.time_epoch', 'frame.len', 'frame.caplen'))

    @classmethod
    def default_ports(cls):
        return []


cdef class _FieldDescriptor:
    def __cinit__(self, int layer_index, str field_name):
        self.layer_index = layer_index
        self.field_name = field_name
        self.field_id = known_fields.get(field_name, FIELD_DYNAMIC)


cdef inline object _descriptor_value(_FieldDescriptor descriptor,
                                     list layers):
    cdef:
        object layer = layers[descriptor.layer_index]
        unsigned char field_id = descriptor.field_id

    if isinstance(layer, Frame):
        if field_id == FIELD_FRAME_TIME:
            return (<Frame>layer).ts
        elif field_id == FIELD_FRAME_LEN:
            return (<Frame>layer).hdr.len
        elif field_id == FIELD_FRAME_CAPLEN:
            return (<Frame>layer).hdr.caplen
    elif isinstance(layer, Ethernet):
        if field_id == FIELD_ETH_SRC or field_id == FIELD_ETH_DST:
            return (<Ethernet>layer).get_field_val(descriptor.field_name)
        elif field_id == FIELD_ETH_TYPE:
            return (<Ethernet>layer).type
    elif isinstance(layer, IP):
        if field_id == FIELD_IP_SRC or field_id == FIELD_IP_DST:
            return (<IP>layer).get_field_val(descriptor.field_name)
        elif field_id == FIELD_IP_VERSION:
            return (<IP>layer)._version_iphl >> 4
        elif field_id == FIELD_IP_HDR_LEN:
            return (<IP>layer)._version_iphl & 0x0f
        elif field_id == FIELD_IP_LEN:
            return (<IP>layer).total_len
        elif field_id == FIELD_IP_TTL:
            return (<IP>layer).ttl
    elif isinstance(layer, UDP):
        if field_id == FIELD_UDP_SRCPORT:
            return (<UDP>layer).sport
        elif field_id == FIELD_UDP_DSTPORT:
            return (<UDP>layer).dport
        elif field_id == FIELD_UDP_LENGTH:
            return (<UDP>layer).ulen
        elif field_id == FIELD_UDP_CHECKSUM:
            return (<UDP>layer).checksum
    elif isinstance(layer, TCP):
        if field_id == FIELD_TCP_SRCPORT:
            return (<TCP>layer).sport
        elif field_id == FIELD_TCP_DSTPORT:
            return (<TCP>layer).dport
        elif field_id == FIELD_TCP_SEQ:
            return (<TCP>layer).sequence
        elif field_id == FIELD_TCP_ACK:
            return (<TCP>layer).acknowledgment
        elif field_id == FIELD_TCP_HDR_LEN:
            return get_short_nibble((<TCP>layer)._off_flags, 12)
        elif field_id == FIELD_TCP_LEN:
            return (<TCP>layer).ws_len
        elif field_id == FIELD_TCP_FLAGS:
            return (<TCP>layer)._off_flags & 0b111111
        elif field_id == FIELD_TCP_FLAGS_URG:
            return ((<TCP>layer)._off_flags >> 5) & 1
        elif field_id == FIELD_TCP_FLAGS_ACK:
            return ((<TCP>layer)._off_flags >> 4) & 1
        elif field_id == FIELD_TCP_FLAGS_PUSH:
            return ((<TCP>layer)._off_flags >> 3) & 1
        elif field_id == FIELD_TCP_FLAGS_RESET:
            return ((<TCP>layer)._off_flags >> 2) & 1
        elif field_id == FIELD_TCP_FLAGS_SYN:
            return ((<TCP>layer)._off_flags >> 1) & 1
        elif field_id == FIELD_TCP_FLAGS_FIN:
            return (<TCP>layer)._off_flags & 1
        elif field_id == FIELD_TCP_WINDOW_SIZE:
            return (<TCP>layer).window
        elif field_id == FIELD_TCP_CHECKSUM:
            return (<TCP>layer).checksum
        elif field_id == FIELD_TCP_URGENT_POINTER:
            return (<TCP>layer).urg_ptr
    elif isinstance(layer, IP6):
        if field_id == FIELD_IPV6_VERSION:
            return (<IP6>layer)._v_tc_flow >> 28
        elif field_id == FIELD_IPV6_TCLASS:
            return ((<IP6>layer)._v_tc_flow >> 20) & 0xff
        elif field_id == FIELD_IPV6_FLOW:
            return (<IP6>layer)._v_tc_flow & 0xfffff
        elif field_id == FIELD_IPV6_PLEN:
            return (<IP6>layer).payload_len
        elif field_id == FIELD_IPV6_NXT:
            return (<IP6>layer)._nh
        elif field_id == FIELD_IPV6_HLIM:
            return (<IP6>layer).hop_limit
        elif field_id == FIELD_IPV6_SRC or field_id == FIELD_IPV6_DST:
            return (<IP6>layer).get_field_val(descriptor.field_name)
    if isinstance(layer, PKT):
        return (<PKT>layer).get_field_val(descriptor.field_name)
    return layer.get_field_val(descriptor.field_name)


cdef str field_key(str field_name):
    """Map a requested field name onto the key its layer registered under.

    Only the payload offset fields need any mapping: a caller asks for
    'tcp.payload.offset[0:4]', but TCP registers the field once, under the
    placeholder name 'tcp.payload.offset[x:y]'. Everything else is its own
    key.

    :param field_name: the field name a caller asked for.
    :return: the key to look up in PcapQuery.fields.
    """
    if field_name[:PLOAD_F_LEN] in PLOAD_FIELDS:
        return field_name[:PLOAD_F_LEN] + PLOAD_SUFFIX
    return field_name


cdef class PcapQuery:
    """Object that performs pcap_query. Supports adding additional packet
    classes. Also supports custom layer 7 port mapping.
    """
    def __init__(self, *args, **kwargs):
        """Create a PcapQuery object.

        Args:
            :devicename (str): Device to use as a pkt source. If the
                string matches any device on the local system that will be
                used otherwise an Exception will be raised. Will cause
                Exception if specified alone with filename.
            :filename (str): Path to pcap file to use as a pkt source. If the
                file can be opened it will be used otherwise an Exception will
                be raised. Will cause Exception if specified alone with
                devicename.
            :wshark_fields (list of str): A list of strings that specifies what
                data and in what order is returned. These will be the header
                columns if the data is returned in list context.
            :pkt_classes (list): A list of additional packet classes to be
                used.  Each class must have a class function query_info() that
                returns a tuple of packet type and a tuple of supported field
                names. See the packets tutorial for implementation
                details.
            :l7_ports (dict): A dictionary containing a map of port numbers
                (the keys) and packet classes (the values) to be used by layer
                4 protocols like TCP and UDP to decode payload.
            :bpf_filter (str): A BPF filter to add to the packet source. Works
                for both device and file queries.
            :snaplen (int): Length of data to read off the wires. Default is
                0, meaning the whole frame; PCAPSocket resolves that to
                libpcap's maximum, because libpcap before 1.9 reads a snaplen
                of 0 as zero bytes per packet. Only effects devicename
                PcapQuery objects.
            :promisc (int): Operate the network socket in promiscuous mode.
                Only effects devicename PcapQuery objects.
            :to_ms (int): The number of millisecs to wait and buffer packets
                before returning data. Default is 50. Values of 10 - 100 seem
                reasonable. Only effects devicename PcapQuery objects.
                If the traffic will be intermittent you will want to set this
                to a higher number or PcapQuery may return no data.
            :stop_event (threading.Event or equivalent. Must support
                foo.is_set()) used to stop iteration in a threading or
                multiprocess context.
            :on_decode_error (str): ``'raise'``, the default, lets the
                exception from a frame a decoder rejects end the query.
                ``'count'`` reports that frame with the fields that do
                decode -- its Layer-7 fields None -- and counts it in
                ``decode_errors``, with the exception in
                ``last_decode_error``.
        """
        cdef:
            list default_classes
            uint16_t ptype, port
            int snaplen, promisc, to_ms, rval
            tuple pfields
            str pfield, dev, file
            object pkt_class

        dev = kwargs.get('devicename')
        file = kwargs.get('filename')
        self.decode_context = kwargs.get('decode_context')
        self.use_device = 0
        if dev and file:
            raise ValueError("'devicename' and 'filename' can't be specified "
                             "together. Please include one or the other.")
        elif dev:
            if valid_dev(dev):
                self.use_device = 1
                self.srcname = dev
            else:
                raise ValueError('Could not find {} on this system. Please'
                                 'specify a valid device.'.format(dev))
        elif file:
            if valid_file(file):
                self.srcname = file
            else:
                # file, not dev: dev is None on this branch, so a bad
                # filename reported 'Could not open None for reading'.
                raise ValueError('Could not open {} for reading. Please check '
                                 'permissions or specify a valid file.'
                                 ''.format(file))
        else:
            raise ValueError("Either 'devicename' or 'filename' must be "
                             "defined.")

        if self.use_device:
            # 0 means the whole frame; PCAPSocket resolves it.
            snaplen = kwargs.get('snaplen', 0)
            promisc = kwargs.get('promisc', 1)
            to_ms = kwargs.get('to_ms', 50)
            self.reader = PCAPSocket(devicename=self.srcname,
                                     snaplen=snaplen,
                                     promisc=promisc,
                                     to_ms=to_ms,
                                     decode_context=self.decode_context)
        else:
            self.reader = PCAPReader(filename=self.srcname,
                                     decode_context=self.decode_context)
        self.decode_context = self.reader.decode_context

        if self.reader and kwargs.get('bpf_filter'):
            rval = self.reader.add_bpf_filter(kwargs.get('bpf_filter'))
            if rval != 0:
                raise ValueError("Could not compile bpf_filter: '{}'"
                                 "".format(kwargs.get('bpf_filter')))

        self.layer_order = list()
        self.field_descriptors = list()
        self.fields = dict()
        self.l7_ports = dict()
        self.wshark_fields = kwargs.get('wshark_fields', list())


        default_classes = [Frame, Ethernet, IP, IP6, ICMP, ICMP6, IGMP, TCP,
                           UDP, ARP, MPLS]
        if ('pkt_classes' in kwargs and
                isinstance(kwargs['pkt_classes'], list)):
            default_classes.extend(kwargs['pkt_classes'])

        for pkt_class in default_classes:
            ptype, pfields = pkt_class.query_info()
            for pfield in pfields:
                self.fields[pfield] = ptype
            for port in pkt_class.default_ports():
                self.l7_ports[port] = pkt_class
        self.l7_ports.update(kwargs.get('l7_ports', dict()))

        if not self.fields_supported(self.wshark_fields):
            raise ValueError("This PcapQuery object does not support the "
                             "following wshark_fields list: {0} {1}"
                             "".format(self.wshark_fields, self.fields))

        for pfield in self.wshark_fields:
            ptype = self.fields[field_key(pfield)]
            if ptype not in self.layer_order:
                self.layer_order.append(ptype)
            self.field_descriptors.append(_FieldDescriptor(
                self.layer_order.index(ptype), pfield))

        self._skip_decode = (len(self.layer_order) == 0 or
                            (len(self.layer_order) == 1 and
                             self.layer_order[0] == PQ_FRAME))
        self.stop_event = kwargs.get('stop_event', Event())
        on_decode_error = kwargs.get('on_decode_error', 'raise')
        if on_decode_error not in ('raise', 'count'):
            raise ValueError("on_decode_error must be 'raise' or 'count', "
                             "not {0!r}".format(on_decode_error))
        self._count_errors = on_decode_error == 'count'
        self.decode_errors = 0
        self.last_decode_error = None

    def stats(self):
        """libpcap's capture statistics for a devicename query.

        See :py:meth:`PCAPSocket.stats <packets.core.pcap.PCAPSocket.stats>`.
        A filename query has none, and raises ValueError.
        """
        if not self.use_device:
            raise ValueError('PcapQuery.stats() needs a devicename query; '
                             'libpcap keeps no statistics for a file.')
        return (<PCAPSocket>self.reader).stats()

    cdef tuple _extract_row(self, list layers):
        cdef:
            Py_ssize_t i, count = len(self.field_descriptors)
            _FieldDescriptor descriptor
            list values = [None] * count

        for i in range(count):
            descriptor = self.field_descriptors[i]
            values[i] = _descriptor_value(descriptor, layers)
        return tuple(values)

    cpdef dict show_fields(self):
        return self.fields

    cpdef bint fields_supported(self, list field_names):
        """Helper function that checks a list of field names to see if THIS
        instance of PcapQuery can service all of the fields. Used, for example,
        by a wrapper that falls back on tshark, with its larger set of
        supported fields, when this returns 0.

        Args:
            :field_names (list): Field names to be used by a follow up query.

        Returns: 
            :bool: 1 if all fields are supported, 0 otherwise.
        """
        cdef:
            list fields
            object groups
            unsigned char field_failed, found
            str this_field

        field_failed = 0
        for this_field in field_names:
            found = 0
            if (this_field not in self.fields and
                    this_field[:PLOAD_F_LEN] in PLOAD_FIELDS):
                groups = offset_re.match(this_field)
                if groups:
                    if int(groups.groups()[1]) < int(groups.groups()[2]):
                        found = 1
                    else:
                        # An unsupported field, reported the same way as any
                        # other. This used to print to stdout and then fall
                        # through to the same result.
                        found = 0
            elif this_field in self.fields:
                found = 1

            if not found:
                field_failed = 1
        if field_failed:
            return 0
        else:
            return 1

    def __iter__(self):
        return self

    cdef bytes _read(self, double *ts, pcap_pkthdr_t *hdr, int *status):
        """Read the next packet from the reader without going through its
        __next__, which converts the header to a dict that a Frame then
        converts back. Returns None, with status RAW_TIMEOUT or RAW_END,
        when there is no packet."""
        if self.use_device:
            return (<PCAPSocket>self.reader)._next_raw(ts, hdr, status)
        return (<PCAPReader>self.reader)._next_raw(ts, hdr, status)

    cdef list _layers(self, bytes pkt, double ts, pcap_pkthdr_t *hdr):
        """The layer for each entry of layer_order, decoding pkt if any
        layer other than the frame is wanted."""
        cdef:
            PKT spkt
            Frame frame = Frame.__new__(Frame)
            uint16_t pq_type
            list layers = list()

        # Every frame entry of a row is the same values, so one Frame
        # serves them all; nothing a row extracts writes to it.
        frame.ts = ts
        frame.hdr = hdr[0]
        if self._skip_decode:
            if len(pkt) < 14:
                if not self._count_errors:
                    Ethernet(pkt)
                self.decode_errors += 1
                self.last_decode_error = ValueError(
                    'Ethernet: frame of {0} bytes is shorter than its '
                    'header'.format(len(pkt)))
            for pq_type in self.layer_order:
                layers.append(frame)
        else:
            spkt = self._decode(pkt)
            for pq_type in self.layer_order:
                if pq_type == PQ_FRAME:
                    layers.append(frame)
                elif spkt is None:
                    layers.append(_NO_LAYER)
                else:
                    layers.append(spkt.get_layer_by_type(pq_type))
        return layers

    cdef PKT _decode(self, bytes pkt):
        """Decode one frame, or as much of it as decodes.

        By default a frame a decoder rejects raises, and so ends the query:
        a caller who asked for a decoded field is told it could not have it
        (see TestFrameOnlyQuery in test_perf_paths.py). A long-running query
        over real traffic -- above all a live capture -- will meet such a
        frame sooner or later, though: a record type a Layer-7 parser does
        not handle, a body cut short, a malformed packet. With
        on_decode_error='count' the frame is decoded again without Layer-7
        ports, so its Layer 2 to 4 fields are still reported and only its
        Layer-7 fields are None, and failing that its row has only frame
        fields. decode_errors is incremented and the exception kept in
        last_decode_error.

        Ethernet() itself is unchanged and still raises; this is policy for
        a query over a stream of frames. TypeError is never counted: it is a
        bad l7_ports or pkt_classes argument, and is wrong for every frame.
        """
        try:
            return Ethernet(pkt, l7_ports=self.l7_ports,
                            decode_context=self.decode_context)
        except TypeError:
            raise
        except Exception as ex:
            if not self._count_errors:
                raise
            self.decode_errors += 1
            self.last_decode_error = ex
        try:
            return Ethernet(pkt)
        except TypeError:
            raise
        except Exception:
            return None

    def __next__(self):
        cdef:
            bytes pkt
            double ts
            pcap_pkthdr_t hdr
            int status

        while not self.stop_event.is_set():
            pkt = self._read(&ts, &hdr, &status)
            if status == RAW_END:
                break
            if not pkt:
                if self.use_device:
                    # A quiet interval on the wire is not the end of the
                    # capture. Wait for the next read.
                    continue
                break
            return self._extract_row(self._layers(pkt, ts, &hdr))
        raise StopIteration()

    def query(self,
              starttime=0.0,
              endtime=0.0,
              num_packets=0,
              dataframe=0):
        """Manual query function. 

        Args:
            :starttime (double): Timestamp for the first packet of interest.
                Default is 0.0 meaning no start time.
            :endtime (double): Timestamp of the last packet of interest.
                Default is 0.0 meaning no end time.
            :num_packets (int): Maximum number of rows to return.
                Default is 0 meaning all packets.
                NOTE: before 2.1.2 this returned num_packets + 1 rows.
                NOTE: if both endtime and num_packets are specified then the
                first one to match will be in effect.
                num_packets is the count of packets that match the timeframe
                AND the specified fields. Packets outside the timeframe OR that
                don't have any of the specified fields are not counted.
            :dataframe (boolean int) Return data as a pandas dataframe if
                pandas is installed.


        Returns: 
            :default is to return a list of tuples with the data in the order
                that the wshark_fields were specified when creating the
                PcapQuery object.
        """
        cdef:
            bint count_packets, st, et
            int pkts, no_result, status
            bytes pkt
            double ts
            tuple row
            pcap_pkthdr_t hdr
            list data
        if num_packets:
            count_packets = 1
        else:
            count_packets = 0
        if starttime != 0.0:
            st = 1
        else:
            st = 0
        if endtime != 0.0:
            et = 1
        else:
            et = 0

        pkts = 0
        no_result = len(self.field_descriptors)
        data = list()
        while True:
            pkt = self._read(&ts, &hdr, &status)
            if status == RAW_END:
                break
            if not pkt:
                if self.use_device and not self.stop_event.is_set():
                    # Live read timeout. Keep waiting; the caller's endtime,
                    # num_packets or stop_event ends the query.
                    if et and time.time() > endtime:
                        break
                    elif count_packets and pkts >= num_packets:
                        break
                    continue
                break
            else:
                if st and ts < starttime:
                    continue
                elif et and ts > endtime:
                    break
                # pkts is the number of rows already collected, so the test
                # is '>=': at 'pkts > num_packets' the loop went on to accept
                # one more match and returned num_packets + 1 rows.
                elif count_packets and pkts >= num_packets:
                    break
                elif self.stop_event.is_set():
                    break
                else:
                    row = self._extract_row(self._layers(pkt, ts, &hdr))
                    if row.count(None) != no_result:
                        data.append(row)
                        pkts += 1
                    else:
                        continue
        if dataframe:
            if data:
                try:
                    import pandas
                except ImportError as e:
                    raise ImportError("pcap_query's rdf option requires "
                                      "pandas. Please pip install pandas. "
                                      "Error was: {0}".format(e))
                return pandas.DataFrame(data, columns=self.wshark_fields)
            else:
                return None
        else:
            return data