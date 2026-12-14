# Copyright (c) 2026 Riverbed Technology, Inc.
#
# This software is licensed under the terms and conditions of the MIT License
# accompanying the software ("License").  This software is distributed "AS IS"
# as set forth in the License.

"""The host's network interfaces, as the live engine needs them (Linux).

- :func:`links` reads every interface from the kernel over rtnetlink
  (``RTM_GETLINK``): its name, ifIndex, kind (``vlan``, ``bond``, ``veth``
  ...), master, the parent and tag of a VLAN subinterface, and its alias.
- :func:`reported_interfaces` works out which ifIndex a flow captured on an
  interface is reported with. As a router does, that is the interface the
  packet is delivered to: a bond rather than its member, and for a tagged
  frame the VLAN subinterface for that tag.
- :func:`overlaps` finds interfaces that carry the same packets (a bond and
  its members, a parent and its VLAN subinterfaces, a bridge and its
  ports), which must not be captured together (no-double-counting rule 2).
- :func:`feature` reads a NIC feature such as ``rx-vlan-filter`` through
  the ethtool ioctl, without the ethtool program.

Plain Python on the control path: none of this runs per packet.
"""

import ctypes
import fcntl
import socket
import struct
from dataclasses import dataclass
from typing import Optional

# rtnetlink (linux/rtnetlink.h, linux/if_link.h, linux/netlink.h)
_RTM_NEWLINK = 16
_RTM_GETLINK = 18
_NLMSG_ERROR = 2
_NLMSG_DONE = 3
_NLM_F_REQUEST = 0x1
_NLM_F_DUMP = 0x300
_IFLA_IFNAME = 3
_IFLA_MTU = 4
_IFLA_LINK = 5
_IFLA_MASTER = 10
_IFLA_OPERSTATE = 16
_IFLA_LINKINFO = 18
_IFLA_IFALIAS = 20
_IFLA_INFO_KIND = 1
_IFLA_INFO_DATA = 2
_IFLA_VLAN_ID = 1
_IFLA_VLAN_PROTOCOL = 5
_NLA_TYPE_MASK = 0x3FFF          # without NLA_F_NESTED / NLA_F_NET_BYTEORDER
_ARPHRD_LOOPBACK = 772
_IFF_UP = 0x1

#: Kinds of master whose ifIndex is reported for their members' traffic.
AGGREGATES = ('bond', 'team')


@dataclass(frozen=True)
class Link:
    """One network interface."""
    index: int
    name: str
    kind: str = ''              # '' for a plain NIC
    master: int = 0             # the bond or bridge it belongs to, or 0
    parent: int = 0             # a VLAN subinterface's lower device, or 0
    vlan_id: int = 0
    vlan_protocol: int = 0      # 0x8100 or 0x88a8
    alias: Optional[str] = None
    mtu: int = 0
    up: bool = False
    loopback: bool = False


def _attrs(data, offset=0):
    """(type, payload) for each rtattr in data[offset:]."""
    while offset + 4 <= len(data):
        length, kind = struct.unpack_from('=HH', data, offset)
        if length < 4:
            break
        yield kind & _NLA_TYPE_MASK, data[offset + 4:offset + length]
        offset += (length + 3) & ~3


def _text(payload):
    return payload.split(b'\x00', 1)[0].decode('utf-8', 'replace')


def _parse_link(body):
    _family, ifi_type, index, flags, _change = struct.unpack_from(
        '=BxHiII', body)
    info = {'index': index, 'loopback': ifi_type == _ARPHRD_LOOPBACK,
            'up': bool(flags & _IFF_UP)}
    link = 0
    for kind, payload in _attrs(body, 16):
        if kind == _IFLA_IFNAME:
            info['name'] = _text(payload)
        elif kind == _IFLA_MTU:
            info['mtu'] = struct.unpack('=I', payload[:4])[0]
        elif kind == _IFLA_LINK:
            link = struct.unpack('=I', payload[:4])[0]
        elif kind == _IFLA_MASTER:
            info['master'] = struct.unpack('=I', payload[:4])[0]
        elif kind == _IFLA_IFALIAS:
            alias = _text(payload)
            info['alias'] = alias or None
        elif kind == _IFLA_LINKINFO:
            for sub, value in _attrs(payload):
                if sub == _IFLA_INFO_KIND:
                    info['kind'] = _text(value)
                elif sub == _IFLA_INFO_DATA:
                    data = value
            if info.get('kind') == 'vlan':
                for sub, value in _attrs(data):
                    if sub == _IFLA_VLAN_ID:
                        info['vlan_id'] = struct.unpack('=H', value[:2])[0]
                    elif sub == _IFLA_VLAN_PROTOCOL:
                        info['vlan_protocol'] = struct.unpack(
                            '!H', value[:2])[0]
    # IFLA_LINK is the lower device for a VLAN; for a veth it is the peer,
    # often in another namespace, so it is kept only for VLANs.
    if info.get('kind') == 'vlan':
        info['parent'] = link
    return Link(**info)


def links():
    """Every interface in this network namespace, by ifIndex."""
    sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW,
                         socket.NETLINK_ROUTE)
    try:
        sock.bind((0, 0))
        request = struct.pack('=IHHII', 16 + 16, _RTM_GETLINK,
                              _NLM_F_REQUEST | _NLM_F_DUMP, 1, 0)
        request += struct.pack('=BxHiII', socket.AF_UNSPEC, 0, 0, 0, 0)
        sock.send(request)
        out = {}
        while True:
            data = sock.recv(1 << 16)
            offset = 0
            while offset + 16 <= len(data):
                length, kind, _flags, _seq, _pid = struct.unpack_from(
                    '=IHHII', data, offset)
                if length < 16:
                    raise OSError('bad netlink message')
                body = data[offset + 16:offset + length]
                if kind == _NLMSG_DONE:
                    return out
                if kind == _NLMSG_ERROR:
                    code = struct.unpack_from('=i', body)[0]
                    if code:
                        raise OSError(-code, 'RTM_GETLINK failed')
                elif kind == _RTM_NEWLINK:
                    link = _parse_link(body)
                    out[link.index] = link
                offset += (length + 3) & ~3
    finally:
        sock.close()


def by_name(table, name):
    """The Link called ``name`` in a :func:`links` table."""
    for link in table.values():
        if link.name == name:
            return link
    raise ValueError('no interface named %r' % (name,))


def reported_interfaces(table, name):
    """How flows captured on ``name`` are reported: (ifIndex for untagged
    frames, {VLAN ID: ifIndex}). The base is the interface's own ifIndex,
    or its bond's when it is a bond member; a tagged frame is reported on
    the VLAN subinterface for its tag on either, when there is one. A tag
    with no subinterface keeps the base (the host would not deliver it)."""
    link = by_name(table, name)
    base = link.index
    master = table.get(link.master)
    if master is not None and master.kind in AGGREGATES:
        base = master.index
    vlans = {}
    for other in table.values():
        if other.kind != 'vlan' or not other.vlan_id:
            continue
        # The bond's own subinterfaces win over any on the member.
        if other.parent == base or (other.parent == link.index and
                                    other.vlan_id not in vlans):
            vlans[other.vlan_id] = other.index
    return base, vlans


def overlaps(table, names):
    """Pairs of the named interfaces that carry the same packets: one is
    stacked on the other (VLAN on parent, member in bond or bridge), at any
    depth. Rule 2: such interfaces must not be captured together."""
    found = []
    named = [by_name(table, name) for name in names]
    for i, a in enumerate(named):
        for b in named[i + 1:]:
            if _stacked(table, a.index, b.index):
                found.append((a.name, b.name))
    return found


def _stacked(table, a, b):
    """One of a and b is above the other: reachable by going up through
    VLAN subinterfaces and masters. Siblings (two members of one bond) are
    not stacked."""
    def above(low, high):
        todo = [low]
        seen = set()
        while todo:
            i = todo.pop()
            if i == high:
                return True
            if i in seen or i not in table:
                continue
            seen.add(i)
            todo += [other.index for other in table.values()
                     if other.parent == i]
            if table[i].master:
                todo.append(table[i].master)
        return False
    return above(a, b) or above(b, a)


# ethtool (linux/ethtool.h, linux/sockios.h)
_SIOCETHTOOL = 0x8946
_ETHTOOL_GSTRINGS = 0x1B
_ETHTOOL_GSSET_INFO = 0x37
_ETHTOOL_GFEATURES = 0x3A
_ETH_SS_FEATURES = 4
_ETH_GSTRING_LEN = 32


def _buffer(data):
    # Exactly len(data): create_string_buffer adds a NUL otherwise.
    return ctypes.create_string_buffer(data, len(data))


def _ethtool(sock, name, buf):
    ifreq = struct.pack('16sP16x', name.encode(), ctypes.addressof(buf))
    fcntl.ioctl(sock.fileno(), _SIOCETHTOOL, ifreq)


def feature(name, feature_name):
    """A NIC feature's state, as ``ethtool -k`` shows it: a dict with
    ``active`` and ``fixed`` (cannot be changed), or None when the driver
    does not report features or has no such one."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        info = _buffer(
            struct.pack('=IIQI', _ETHTOOL_GSSET_INFO, 0,
                        1 << _ETH_SS_FEATURES, 0))
        try:
            _ethtool(sock, name, info)
        except OSError:
            return None
        _cmd, _res, mask, count = struct.unpack('=IIQI', info.raw)
        if not mask & (1 << _ETH_SS_FEATURES) or not count:
            return None
        strings = _buffer(
            struct.pack('=III', _ETHTOOL_GSTRINGS, _ETH_SS_FEATURES, count) +
            b'\x00' * (count * _ETH_GSTRING_LEN))
        _ethtool(sock, name, strings)
        names = [_text(strings.raw[12 + i * _ETH_GSTRING_LEN:
                                   12 + (i + 1) * _ETH_GSTRING_LEN])
                 for i in range(count)]
        if feature_name not in names:
            return None
        bit = names.index(feature_name)
        blocks = (count + 31) // 32
        feats = _buffer(
            struct.pack('=II', _ETHTOOL_GFEATURES, blocks) +
            b'\x00' * (16 * blocks))
        _ethtool(sock, name, feats)
        available, _requested, active, never = struct.unpack_from(
            '=IIII', feats.raw, 8 + 16 * (bit // 32))
        flag = 1 << (bit % 32)
        return {'active': bool(active & flag),
                'fixed': bool(never & flag) or not available & flag}
    finally:
        sock.close()
