# Copyright (c) 2026 Riverbed Technology, Inc.
#
# This software is licensed under the terms and conditions of the MIT License
# accompanying the software ("License").  This software is distributed "AS IS"
# as set forth in the License.

"""The information elements nfengine can export, and how it computes them.

Every element in the decoder's catalogue
(``packets.protos.netflow.INFORMATION_ELEMENTS``) has exactly one entry
here, in one of four groups:

``KEY`` (A)
    Read from each packet and part of the flow key. Allowed under a flow
    record's ``match``. Three of them (5, 195, 196) may also be used under
    ``collect``, where they take the first packet's value.
``ACCUMULATED`` (B)
    Built up over the flow's packets, under ``collect``. Each has one fixed
    :class:`Rule`.
``ENGINE`` (C)
    Supplied by the engine or its configuration rather than read from a
    packet: interfaces, end reason, identifiers, and the fields that only
    appear in options records.
``REJECTED`` (D)
    Not computable from captured packets (routing-protocol, prefix,
    post-rewrite and 802.11 fields) or not supported yet (sampling,
    postponed to a later release). A record
    that names one is refused when the configuration is validated, with
    the entry's ``reason``.

There are no fields defined at run time. Supporting a new element means
cataloguing it in ``netflow.pyx``, classifying it here, and giving the
engine a C implementation for it.

Names and abstract data types are repeated here so the table can be read
on its own; ``test/test_nfengine_fields.py`` checks them against the
catalogue and against the copy of the IANA registry the catalogue is
tested with, so the two cannot drift.
"""

import enum
import socket
from typing import NamedTuple, Optional

__all__ = ['Group', 'Rule', 'FieldSpec', 'FIELDS', 'FIELDS_BY_NAME',
           'VARIABLE_LENGTH', 'MATCH', 'COLLECT', 'OPTIONS']


class Group(enum.Enum):
    """Where a field's value comes from. The values are the group letters
    the design notes and docs use."""
    KEY = 'A'
    ACCUMULATED = 'B'
    ENGINE = 'C'
    REJECTED = 'D'


class Rule(enum.Enum):
    """How a field under ``collect`` is computed from a flow's packets.

    RFC 7012 section 5: "the exported value of an Information Element is by
    default determined by the first packet observed for the corresponding
    Flow; the description of the Information Element may, however,
    explicitly specify different semantics." So every field is ``FIRST``
    unless its IANA description says otherwise. A rule is fixed per
    element: IANA defines minimum and maximum as separate elements (25/26,
    52/53), never as another rule for the same one.
    """
    FIRST = 'first'     # the flow's first packet (the RFC 7012 default)
    LAST = 'last'       # the flow's last packet: the end timestamps
    SUM = 'sum'         # summed since the flow's previous record (delta)
    TOTAL = 'total'     # summed since the flow was created
    OR = 'or'           # bitwise OR of every packet's value
    MIN = 'min'
    MAX = 'max'


# Where a field may appear.
MATCH = 'match'         # a flow record's key fields
COLLECT = 'collect'     # a flow record's non-key fields
OPTIONS = 'options'     # an options record, as scope or as data

# RFC 7011 section 7: a template field length of 65535 means the value is
# variable length, with its length carried in the record.
VARIABLE_LENGTH = 65535

_TYPE_LENGTHS = {
    'unsigned8': 1, 'unsigned16': 2, 'unsigned32': 4, 'unsigned64': 8,
    'ipv4Address': 4, 'ipv6Address': 16, 'macAddress': 6,
    'dateTimeSeconds': 4, 'dateTimeMilliseconds': 8,
    'dateTimeMicroseconds': 8, 'dateTimeNanoseconds': 8,
    'string': VARIABLE_LENGTH,
}

# RFC 7011 section 6.2: reduced-size encoding applies to the 16, 32 and 64
# bit integer types (and float64, which nfengine does not export). The
# value keeps its type and is sent in fewer bytes; the writer must expire a
# flow before a counter outgrows the width it is sent in.
_REDUCIBLE = frozenset(('unsigned16', 'unsigned32', 'unsigned64'))


class FieldSpec(NamedTuple):
    element_id: int
    name: str
    abstract_type: str          # the IANA abstract data type
    group: Group
    uses: frozenset             # of MATCH, COLLECT, OPTIONS
    rule: Optional[Rule]        # under COLLECT, for packet-derived values
    reason: Optional[str]       # REJECTED only: why

    @property
    def default_length(self):
        """The IANA default length in bytes, or VARIABLE_LENGTH."""
        return _TYPE_LENGTHS[self.abstract_type]

    @property
    def reducible(self):
        """Whether a record may send this field in fewer bytes than its
        default length (RFC 7011 section 6.2)."""
        return self.abstract_type in _REDUCIBLE

    def from_wire(self, raw):
        """The value of ``raw``, this element's bytes in network order, as
        ``packets.protos.netflow`` decodes it: addresses as text, MAC
        addresses as lower-case colon-separated hex, strings as text, and
        everything else as an integer."""
        kind = self.abstract_type
        if kind == 'ipv4Address':
            return socket.inet_ntop(socket.AF_INET, raw)
        if kind == 'ipv6Address':
            return socket.inet_ntop(socket.AF_INET6, raw)
        if kind == 'macAddress':
            return ':'.join('%02x' % byte for byte in raw)
        if kind == 'string':
            return raw.decode('utf-8', 'replace')
        return int.from_bytes(raw, 'big')


def _key(element_id, name, abstract_type, collect=False):
    if collect:
        return FieldSpec(element_id, name, abstract_type, Group.KEY,
                         frozenset((MATCH, COLLECT)), Rule.FIRST, None)
    return FieldSpec(element_id, name, abstract_type, Group.KEY,
                     frozenset((MATCH,)), None, None)


def _acc(element_id, name, abstract_type, rule):
    return FieldSpec(element_id, name, abstract_type, Group.ACCUMULATED,
                     frozenset((COLLECT,)), rule, None)


def _engine(element_id, name, abstract_type, data=True, options=False):
    uses = set()
    if data:
        uses.add(COLLECT)
    if options:
        uses.add(OPTIONS)
    return FieldSpec(element_id, name, abstract_type, Group.ENGINE,
                     frozenset(uses), None, None)


def _rejected(element_id, name, abstract_type, reason):
    return FieldSpec(element_id, name, abstract_type, Group.REJECTED,
                     frozenset(), None, reason)


_ROUTING = 'needs routing-protocol state that a capture does not have'
_PREFIX = 'needs the routing table entry the address matched'
_POST = 'describes the packet after the observation point rewrites it'
_SAMPLING = 'sampling is not supported yet'

_TABLE = (
    # A. Key fields, read from each packet.
    _key(4, 'protocolIdentifier', 'unsigned8'),
    _key(5, 'ipClassOfService', 'unsigned8', collect=True),
    _key(7, 'sourceTransportPort', 'unsigned16'),
    _key(8, 'sourceIPv4Address', 'ipv4Address'),
    _key(11, 'destinationTransportPort', 'unsigned16'),
    _key(12, 'destinationIPv4Address', 'ipv4Address'),
    _key(27, 'sourceIPv6Address', 'ipv6Address'),
    _key(28, 'destinationIPv6Address', 'ipv6Address'),
    _key(31, 'flowLabelIPv6', 'unsigned32'),
    _key(32, 'icmpTypeCodeIPv4', 'unsigned16'),
    _key(56, 'sourceMacAddress', 'macAddress'),
    _key(58, 'vlanId', 'unsigned16'),
    _key(60, 'ipVersion', 'unsigned8'),
    _key(80, 'destinationMacAddress', 'macAddress'),
    _key(139, 'icmpTypeCodeIPv6', 'unsigned16'),
    _key(176, 'icmpTypeIPv4', 'unsigned8'),
    _key(177, 'icmpCodeIPv4', 'unsigned8'),
    _key(178, 'icmpTypeIPv6', 'unsigned8'),
    _key(179, 'icmpCodeIPv6', 'unsigned8'),
    _key(180, 'udpSourcePort', 'unsigned16'),
    _key(181, 'udpDestinationPort', 'unsigned16'),
    _key(182, 'tcpSourcePort', 'unsigned16'),
    _key(183, 'tcpDestinationPort', 'unsigned16'),
    _key(195, 'ipDiffServCodePoint', 'unsigned8', collect=True),
    _key(196, 'ipPrecedence', 'unsigned8', collect=True),

    # B. Accumulated over the flow's packets.
    # Counters. The delta counts restart at each record sent for the flow
    # (an active timeout sends one and keeps the flow); the totals do not.
    _acc(1, 'octetDeltaCount', 'unsigned64', Rule.SUM),
    _acc(2, 'packetDeltaCount', 'unsigned64', Rule.SUM),
    _acc(85, 'octetTotalCount', 'unsigned64', Rule.TOTAL),
    _acc(86, 'packetTotalCount', 'unsigned64', Rule.TOTAL),
    # The only element whose IANA description asks for an OR: "set to 1 if
    # any observed packet of this Flow has the corresponding TCP control
    # bit set". fragmentFlags (197) does not say so, and is FIRST.
    _acc(6, 'tcpControlBits', 'unsigned16', Rule.OR),
    # Minimum and maximum, each its own element with the rule in its IANA
    # description.
    _acc(25, 'minimumIpTotalLength', 'unsigned64', Rule.MIN),
    _acc(26, 'maximumIpTotalLength', 'unsigned64', Rule.MAX),
    _acc(52, 'minimumTTL', 'unsigned8', Rule.MIN),
    _acc(53, 'maximumTTL', 'unsigned8', Rule.MAX),
    # Times of the first and last packet. Their IANA descriptions name the
    # packet, so start is FIRST and end is LAST.
    _acc(22, 'flowStartSysUpTime', 'unsigned32', Rule.FIRST),
    _acc(21, 'flowEndSysUpTime', 'unsigned32', Rule.LAST),
    _acc(150, 'flowStartSeconds', 'dateTimeSeconds', Rule.FIRST),
    _acc(151, 'flowEndSeconds', 'dateTimeSeconds', Rule.LAST),
    _acc(152, 'flowStartMilliseconds', 'dateTimeMilliseconds', Rule.FIRST),
    _acc(153, 'flowEndMilliseconds', 'dateTimeMilliseconds', Rule.LAST),
    _acc(154, 'flowStartMicroseconds', 'dateTimeMicroseconds', Rule.FIRST),
    _acc(155, 'flowEndMicroseconds', 'dateTimeMicroseconds', Rule.LAST),
    _acc(156, 'flowStartNanoseconds', 'dateTimeNanoseconds', Rule.FIRST),
    _acc(157, 'flowEndNanoseconds', 'dateTimeNanoseconds', Rule.LAST),
    _acc(158, 'flowStartDeltaMicroseconds', 'unsigned32', Rule.FIRST),
    _acc(159, 'flowEndDeltaMicroseconds', 'unsigned32', Rule.LAST),
    # Header values whose IANA descriptions name no rule: the first packet's
    # (RFC 7012 section 5). tcpSequenceNumber is the initial sequence
    # number only when the flow's first packet is the SYN.
    _acc(184, 'tcpSequenceNumber', 'unsigned32', Rule.FIRST),
    _acc(185, 'tcpAcknowledgementNumber', 'unsigned32', Rule.FIRST),
    _acc(186, 'tcpWindowSize', 'unsigned16', Rule.FIRST),
    _acc(187, 'tcpUrgentPointer', 'unsigned16', Rule.FIRST),
    _acc(188, 'tcpHeaderLength', 'unsigned8', Rule.FIRST),
    _acc(189, 'ipHeaderLength', 'unsigned8', Rule.FIRST),
    _acc(190, 'totalLengthIPv4', 'unsigned16', Rule.FIRST),
    _acc(191, 'payloadLengthIPv6', 'unsigned16', Rule.FIRST),
    _acc(192, 'ipTTL', 'unsigned8', Rule.FIRST),
    _acc(193, 'nextHeaderIPv6', 'unsigned8', Rule.FIRST),
    _acc(197, 'fragmentFlags', 'unsigned8', Rule.FIRST),

    # C. Supplied by the engine or its configuration.
    # In data records; those that also scope an options record say so.
    _engine(3, 'deltaFlowCount', 'unsigned64'),
    _engine(10, 'ingressInterface', 'unsigned32', options=True),
    _engine(14, 'egressInterface', 'unsigned32'),
    _engine(61, 'flowDirection', 'unsigned8'),
    _engine(130, 'exporterIPv4Address', 'ipv4Address', options=True),
    _engine(131, 'exporterIPv6Address', 'ipv6Address', options=True),
    _engine(136, 'flowEndReason', 'unsigned8'),
    _engine(138, 'observationPointId', 'unsigned64'),
    _engine(144, 'exportingProcessId', 'unsigned32', options=True),
    _engine(148, 'flowId', 'unsigned64'),
    _engine(149, 'observationDomainId', 'unsigned32', options=True),
    # Options records only: the interface table, the RFC 7011 section 4
    # statistics, reliability and flow-key records, and the exporter's
    # own transport details.
    _engine(40, 'exportedOctetTotalCount', 'unsigned64', data=False,
            options=True),
    _engine(41, 'exportedMessageTotalCount', 'unsigned64', data=False,
            options=True),
    _engine(42, 'exportedFlowRecordTotalCount', 'unsigned64', data=False,
            options=True),
    _engine(82, 'interfaceName', 'string', data=False, options=True),
    _engine(83, 'interfaceDescription', 'string', data=False, options=True),
    _engine(143, 'meteringProcessId', 'unsigned32', data=False,
            options=True),
    _engine(145, 'templateId', 'unsigned16', data=False, options=True),
    _engine(164, 'ignoredPacketTotalCount', 'unsigned64', data=False,
            options=True),
    _engine(166, 'notSentFlowTotalCount', 'unsigned64', data=False,
            options=True),
    _engine(167, 'notSentPacketTotalCount', 'unsigned64', data=False,
            options=True),
    _engine(168, 'notSentOctetTotalCount', 'unsigned64', data=False,
            options=True),
    _engine(173, 'flowKeyIndicator', 'unsigned64', data=False,
            options=True),
    _engine(211, 'collectorIPv4Address', 'ipv4Address', data=False,
            options=True),
    _engine(212, 'collectorIPv6Address', 'ipv6Address', data=False,
            options=True),
    _engine(214, 'exportProtocolVersion', 'unsigned8', data=False,
            options=True),
    _engine(215, 'exportTransportProtocol', 'unsigned8', data=False,
            options=True),
    _engine(216, 'collectorTransportPort', 'unsigned16', data=False,
            options=True),
    _engine(217, 'exporterTransportPort', 'unsigned16', data=False,
            options=True),
    _engine(323, 'observationTimeMilliseconds', 'dateTimeMilliseconds',
            data=False, options=True),

    # D. Rejected.
    _rejected(9, 'sourceIPv4PrefixLength', 'unsigned8', _PREFIX),
    _rejected(13, 'destinationIPv4PrefixLength', 'unsigned8', _PREFIX),
    _rejected(15, 'ipNextHopIPv4Address', 'ipv4Address', _ROUTING),
    _rejected(16, 'bgpSourceAsNumber', 'unsigned32', _ROUTING),
    _rejected(17, 'bgpDestinationAsNumber', 'unsigned32', _ROUTING),
    _rejected(18, 'bgpNextHopIPv4Address', 'ipv4Address', _ROUTING),
    _rejected(23, 'postOctetDeltaCount', 'unsigned64', _POST),
    _rejected(24, 'postPacketDeltaCount', 'unsigned64', _POST),
    _rejected(29, 'sourceIPv6PrefixLength', 'unsigned8', _PREFIX),
    _rejected(30, 'destinationIPv6PrefixLength', 'unsigned8', _PREFIX),
    _rejected(34, 'samplingInterval', 'unsigned32', _SAMPLING),
    _rejected(35, 'samplingAlgorithm', 'unsigned8', _SAMPLING),
    _rejected(44, 'sourceIPv4Prefix', 'ipv4Address', _PREFIX),
    _rejected(45, 'destinationIPv4Prefix', 'ipv4Address', _PREFIX),
    _rejected(57, 'postDestinationMacAddress', 'macAddress', _POST),
    _rejected(59, 'postVlanId', 'unsigned16', _POST),
    _rejected(62, 'ipNextHopIPv6Address', 'ipv6Address', _ROUTING),
    _rejected(63, 'bgpNextHopIPv6Address', 'ipv6Address', _ROUTING),
    _rejected(81, 'postSourceMacAddress', 'macAddress', _POST),
    _rejected(147, 'wlanSSID', 'string', 'needs 802.11 association state'),
)

FIELDS = {spec.element_id: spec for spec in _TABLE}
FIELDS_BY_NAME = {spec.name: spec for spec in _TABLE}
