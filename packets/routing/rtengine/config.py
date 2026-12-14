# Copyright (c) 2026 Riverbed Technology, Inc.
#
# This software is licensed under the terms and conditions of the MIT License
# accompanying the software ("License").  This software is distributed "AS IS"
# as set forth in the License.

"""rtengine's configuration schema and the types only rtengine uses.

The store itself -- validation, diffs, revisions, secret redaction -- is
shared with the other engines and lives in
:mod:`packets.engine_common.config`. What is here is rtengine's vocabulary:

* the core sections (``ip``, ``ipv6``, ``route-map``, ``api``), with the
  protocol plugins grafting their own sections in under ``router``;
* the key and value types for prefixes, addresses, AS numbers and address
  families, checked with the RIB's own prefix parser so that the
  configuration accepts exactly what the RIB can hold;
* :class:`ConfigStore`, the shared store with those two filled in.
"""

from packets.engine_common.config import (BASE_KEY_TYPES, api_schema)
from packets.engine_common.config import ConfigStore as _BaseStore


# --- types ------------------------------------------------------------------

def _parse(text):
    # Imported here: the RIB extension is compiled, and this module is
    # imported while the package __init__ is still being built.
    from packets.routing.rtengine.rib.prefix import parse_prefix

    return parse_prefix(text)


def _check_prefix_key(key):
    _parse(key)


def _check_addr_key(key):
    if not _parse(key).is_host:
        raise ValueError('expected a bare address, not a prefix: %r'
                         % (key,))


def _check_asn_key(key):
    # Autonomous system numbers arrive as JSON object keys, so they are
    # strings even though they are numbers. 4-octet range, and 0 and
    # 65535/4294967295 are reserved.
    if not (isinstance(key, str) and key.isdigit()):
        raise ValueError('AS number must be digits: %r' % (key,))
    asn = int(key)
    if asn < 1 or asn > 4294967295:
        raise ValueError('AS number %d out of range' % asn)


def _check_afi_key(key):
    if key not in ('ipv4', 'ipv6'):
        raise ValueError("address family must be 'ipv4' or 'ipv6', not %r"
                         % (key,))


def _check_safi_key(key):
    if key not in ('unicast',):
        raise ValueError("only 'unicast' is supported in v1, not %r"
                         % (key,))


def _check_string(value):
    if not isinstance(value, str):
        raise ValueError('expected a string, got %s'
                         % type(value).__name__)


def _check_prefix(value):
    _check_string(value)
    _parse(value)


def _check_addr(value):
    _check_string(value)
    if not _parse(value).is_host:
        raise ValueError('expected a bare address, not a prefix')


KEY_TYPES = dict(BASE_KEY_TYPES, prefix=_check_prefix_key,
                 addr=_check_addr_key, asn=_check_asn_key,
                 afi=_check_afi_key, safi=_check_safi_key)

VALUE_TYPES = {'prefix': _check_prefix, 'addr': _check_addr}


# --- the core schema --------------------------------------------------------

_PREFIX_LIST_ENTRY = {
    'type': 'dict',
    'keys': {
        'seq': {'type': 'int', 'min': 1, 'max': 4294967295},
        'action': {'type': 'str', 'choices': ('permit', 'deny'),
                   'required': True},
        'prefix': {'type': 'prefix', 'required': True},
        'le': {'type': 'int', 'min': 0, 'max': 128},
        'ge': {'type': 'int', 'min': 0, 'max': 128},
    },
}

_ROUTE_MAP_CLAUSE = {
    'type': 'dict',
    'keys': {
        'seq': {'type': 'int', 'min': 1, 'max': 65535},
        'action': {'type': 'str', 'choices': ('permit', 'deny'),
                   'required': True},
        # match/set contents are the policy engine's vocabulary and are
        # validated by it in the stage that implements it; accepting them
        # opaquely here keeps this schema from having to grow every time a
        # match clause is added.
        'match': {'type': 'any'},
        'set': {'type': 'any'},
    },
}

_STATIC_ROUTE = {
    'type': 'dict',
    'keys': {
        'next-hop': {'type': 'addr', 'required': True},
        'distance': {'type': 'int', 'min': 0, 'max': 255, 'default': 1},
        'metric': {'type': 'int', 'min': 0, 'max': 4294967295, 'default': 0},
    },
}

_ROUTE_INSTALL = {
    'type': 'dict',
    'keys': {
        # Off by default and deliberately so: importing a library must never
        # be enough to make it write the kernel routing table.
        'install': {'type': 'bool', 'default': False},
        'table': {'type': 'int', 'min': 0, 'max': 4294967295,
                  'default': 254},
        # 190: free on every deployment target checked, and clear of the
        # block iproute2 reserves for routing daemons (186 bgp, 187 isis,
        # 188 ospf, 189 rip, 192 eigrp). Our own id is what makes
        # NLM_F_REPLACE safe -- it can only ever replace our routes.
        'protocol': {'type': 'int', 'min': 1, 'max': 255, 'default': 190},
        'priority': {
            'type': 'dict',
            'keys': {
                'ebgp': {'type': 'int', 'min': 0, 'max': 4294967295,
                         'default': 20},
                'ibgp': {'type': 'int', 'min': 0, 'max': 4294967295,
                         'default': 200},
            },
        },
        'retain-on-shutdown': {'type': 'bool', 'default': False},
        'static': {'type': 'dict', 'key_type': 'prefix',
                   'value': _STATIC_ROUTE},
        # Off by default, and the default is the safe one rather than the
        # strict one: a control-plane speaker with no forwarding plane and
        # no IGP has nothing to validate a next-hop against, so turning
        # this on without a resolver table would make every learned path
        # ineligible. See rib/resolver.py.
        'validate-next-hop': {'type': 'bool', 'default': False},
        # FRR's `ip nht resolve-via-default` (P-3): whether a default
        # route may vouch for a next hop. Off, because a default covers
        # every address and so proves nothing about any of them.
        'resolve-via-default': {'type': 'bool', 'default': False},
        # Read-only import of the kernel's own routes into the resolver.
        # Accepted by the schema but not implemented yet: it is a second
        # Linux-only netlink path and it lands with the sink that already
        # needs one, so configuring it today changes nothing.
        'kernel-import': {'type': 'bool', 'default': False},
    },
}

#: Where the API listens unless told otherwise. Loopback, because an
#: engine that started serving its configuration to the network because
#: somebody imported a library would be indefensible.
DEFAULT_API_BIND = '127.0.0.1:8179'

#: The API's default port. 8179 is 179 -- BGP -- in the 8000 range, which
#: is a mnemonic rather than a registration.
DEFAULT_API_PORT = 8179


#: The sections the core owns. Plugins add their own under ``router``.
CORE_SCHEMA = {
    'type': 'dict',
    'keys': {
        # Filled in per registered plugin; an empty keys dict rejects
        # everything, which is the right answer for an engine with no
        # plugins registered.
        'router': {'type': 'dict', 'keys': {}},
        'ip': {
            'type': 'dict',
            'keys': {
                'prefix-list': {'type': 'dict', 'key_type': 'name',
                                'value': {'type': 'list',
                                          'item': _PREFIX_LIST_ENTRY}},
                # Entries are the policy engine's to judge, as route-map
                # match/set bodies are: PolicyStore.validate checks the
                # keys, the regex/pattern synonym and the P-2 regex guard,
                # and names the rule a pattern broke. Without this key at
                # all (S6-a) no AS-path list could be configured.
                'as-path-access-list': {'type': 'dict', 'key_type': 'name',
                                        'value': {'type': 'list',
                                                  'item': {'type': 'any'}}},
                'route': _ROUTE_INSTALL,
            },
        },
        'ipv6': {
            'type': 'dict',
            'keys': {
                'prefix-list': {'type': 'dict', 'key_type': 'name',
                                'value': {'type': 'list',
                                          'item': _PREFIX_LIST_ENTRY}},
                'route': {
                    'type': 'dict',
                    'keys': {
                        'static': {'type': 'dict', 'key_type': 'prefix',
                                   'value': _STATIC_ROUTE},
                    },
                },
            },
        },
        'route-map': {'type': 'dict', 'key_type': 'name',
                      'value': {'type': 'list',
                                'item': _ROUTE_MAP_CLAUSE}},
        'api': api_schema(DEFAULT_API_BIND),
    },
}


class ConfigStore(_BaseStore):
    """The shared configuration store, with rtengine's schema and types.

    :param document: the initial document, validated immediately.
    :param schema: the root schema; defaults to :data:`CORE_SCHEMA`.
    :raises ConfigError: the initial document is invalid.
    """

    SCHEMA = CORE_SCHEMA
    KEY_TYPES = KEY_TYPES
    VALUE_TYPES = VALUE_TYPES
