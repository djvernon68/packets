# Copyright (c) 2026 Riverbed Technology, Inc.
#
# This software is licensed under the terms and conditions of the MIT License
# accompanying the software ("License").  This software is distributed "AS IS"
# as set forth in the License.

"""Built-in flow records, template IDs, and the options records.

**Built-in records.** ``netflow-original`` is the record a NetFlow v5
exporter requires, because v5 has one fixed layout (the published v5
format) and no templates. Its key adds ``icmpTypeCodeIPv4`` to the 5-tuple,
because v5 carries an ICMP flow's type and code in the destination port
(type * 256 + code), so on the wire it is part of the key; its counters are
4 bytes, the width v5 sends them in, so the cache splits a record before
one could wrap.

**Template IDs** come from the layout (RFC 7011 section 3.4.1 and RFC 3954
both reserve 0-255): the first four bytes of SHA-256 over a canonical
encoding of the template, mapped onto 256-65535. The same layout always
gets the same ID, and a different layout a different one unless two
hashes collide, which :class:`TemplateIds` resolves per export stream by
taking the next free ID.

**Options records** (answer 13): the five kinds nfengine can fill with
measured values. Each is defined here per protocol version, as scope
fields and option fields. A field whose value nfengine does not have is
left out of the template rather than sent as zero, so a kind can have
more than one layout; each layout gets its own template ID.
"""

import hashlib
import struct

from packets.nfengine.fields import FIELDS_BY_NAME, VARIABLE_LENGTH

__all__ = ['NETFLOW_ORIGINAL', 'BUILTIN_RECORDS', 'layout_template_id',
           'TemplateIds', 'OPTIONS', 'V9_SCOPE_SYSTEM', 'V9_SCOPE_INTERFACE',
           'V9_INTERFACE_NAME_LENGTH', 'V9_INTERFACE_DESCRIPTION_LENGTH']

#: (match, collect) of the built-in ``netflow-original`` record.
NETFLOW_ORIGINAL = (
    ('sourceIPv4Address', 'destinationIPv4Address', 'protocolIdentifier',
     'sourceTransportPort', 'destinationTransportPort', 'icmpTypeCodeIPv4',
     'ipClassOfService'),
    ('ingressInterface', 'egressInterface', ('octetDeltaCount', 4),
     ('packetDeltaCount', 4), 'flowStartSysUpTime', 'flowEndSysUpTime',
     'tcpControlBits'),
)

BUILTIN_RECORDS = {'netflow-original': NETFLOW_ORIGINAL}

_FIRST_ID = 256
_ID_SPAN = 65536 - _FIRST_ID


def layout_template_id(fields, scope_count=0, options=False):
    """The template ID a layout derives: ``fields`` is a sequence of
    ``(enterprise_number, element_id, length)``; ``scope_count`` and
    ``options`` say whether it is an options template and how many of its
    fields are scope fields. Python's ``hash()`` is not used, because it
    changes from run to run."""
    canon = bytearray(b'O' if options else b'D')
    canon += struct.pack('!H', scope_count)
    for enterprise, element_id, length in fields:
        canon += struct.pack('!IHH', enterprise, element_id, length)
    digest = hashlib.sha256(bytes(canon)).digest()
    return _FIRST_ID + int.from_bytes(digest[:4], 'big') % _ID_SPAN


class TemplateIds:
    """The template IDs used on one export stream (one collector, one
    observation domain), where IDs must be unique (RFC 7011 section 3.4.1).

    ``preset`` maps layouts to IDs already handed out, for example from a
    saved configuration, so that a layout keeps its ID across restarts and
    a later layout cannot take an ID a collector still associates with
    something else."""

    def __init__(self, preset=None):
        self._by_layout = {}
        self._by_id = {}
        for layout, template_id in (preset or {}).items():
            self._take(layout, template_id)

    def _take(self, layout, template_id):
        if template_id in self._by_id and self._by_id[template_id] != layout:
            raise ValueError('template ID %d is already in use' % template_id)
        self._by_layout[layout] = template_id
        self._by_id[template_id] = layout

    def get(self, fields, scope_count=0, options=False):
        layout = (bool(options), scope_count, tuple(map(tuple, fields)))
        template_id = self._by_layout.get(layout)
        if template_id is not None:
            return template_id
        template_id = layout_template_id(fields, scope_count, options)
        for _ in range(_ID_SPAN):
            if template_id not in self._by_id:
                self._take(layout, template_id)
                return template_id
            template_id = (_FIRST_ID + (template_id - _FIRST_ID + 1) %
                           _ID_SPAN)
        raise ValueError('no template ID is free')

    def mapping(self):
        """Layout -> ID, for saving."""
        return dict(self._by_layout)


# NetFlow v9 scope field types (RFC 3954 section 6.1). They are not
# information elements: in a v9 options template the scope fields have
# their own numbering.
V9_SCOPE_SYSTEM = 1
V9_SCOPE_INTERFACE = 2

# v9 has no variable-length fields, so names are sent zero-padded at a
# fixed length (and cut at it).
V9_INTERFACE_NAME_LENGTH = 32
V9_INTERFACE_DESCRIPTION_LENGTH = 64


def _ie(name, length=None):
    spec = FIELDS_BY_NAME[name]
    return (name, spec.element_id,
            spec.default_length if length is None else length)


# kind -> version -> (scope fields, option fields, optional names). Each
# field is (row key, element or v9 scope type, length). A row key in
# ``optional`` may be missing from a row (no value measured): the field is
# then left out of that row's template. Lengths of VARIABLE_LENGTH are
# IPFIX variable-length fields (RFC 7011 section 7).
OPTIONS = {
    # RFC 7011 section 4.1. RFC 3954 defines 40-42 too, scoped by System.
    'metering-statistics': {
        10: ((_ie('observationDomainId'), _ie('meteringProcessId')),
             (_ie('exportedMessageTotalCount'),
              _ie('exportedFlowRecordTotalCount'),
              _ie('exportedOctetTotalCount')), ()),
        9: ((('system', V9_SCOPE_SYSTEM, 4),),
            (_ie('exportedMessageTotalCount'),
             _ie('exportedFlowRecordTotalCount'),
             _ie('exportedOctetTotalCount')), ()),
    },
    # RFC 7011 section 4.2. ignoredOctetTotalCount (165) is left out: the
    # kernel counts dropped packets, not their bytes. The two times use
    # observationTimeMilliseconds, which the RFC allows; they exist only
    # once something has been ignored.
    'metering-reliability': {
        10: ((_ie('observationDomainId'), _ie('meteringProcessId')),
             (_ie('ignoredPacketTotalCount'),
              ('firstIgnored',) + _ie('observationTimeMilliseconds')[1:],
              ('lastIgnored',) + _ie('observationTimeMilliseconds')[1:]),
             ('firstIgnored', 'lastIgnored')),
    },
    # RFC 7011 section 4.3, scoped by exportingProcessId.
    'exporting-reliability': {
        10: ((_ie('exportingProcessId'),),
             (_ie('notSentFlowTotalCount'), _ie('notSentPacketTotalCount'),
              _ie('notSentOctetTotalCount'),
              ('firstDropped',) + _ie('observationTimeMilliseconds')[1:],
              ('lastDropped',) + _ie('observationTimeMilliseconds')[1:]),
             ('firstDropped', 'lastDropped')),
    },
    # RFC 7011 section 4.4.
    'flow-keys': {
        10: ((_ie('templateId'),), (_ie('flowKeyIndicator'),), ()),
    },
    # Common router practice, no RFC template: ifIndex to name and
    # description, so a collector can name the interfaces in flow records.
    # v9 sends it too, as routers do, with fixed-length names.
    'interface-table': {
        10: ((_ie('ingressInterface'),),
             (_ie('interfaceName', VARIABLE_LENGTH),
              _ie('interfaceDescription', VARIABLE_LENGTH)),
             ('interfaceDescription',)),
        9: ((('ingressInterface', V9_SCOPE_INTERFACE, 4),),
            (_ie('interfaceName', V9_INTERFACE_NAME_LENGTH),
             _ie('interfaceDescription', V9_INTERFACE_DESCRIPTION_LENGTH)),
            ('interfaceDescription',)),
    },
}
