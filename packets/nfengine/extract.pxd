# cython: language_level=3
# Copyright (c) 2026 Riverbed Technology, Inc.
#
# This software is licensed under the terms and conditions of the MIT License
# accompanying the software ("License").  This software is distributed "AS IS"
# as set forth in the License.

"""The per-packet half of the flow meter: one pass over a captured packet
that fills an ``nf_pkt`` with every value a flow record can take from it.

The flow cache (cache.pyx) cimports this; nothing here allocates, takes the
GIL or raises.
"""

from libc.stdint cimport uint8_t, uint16_t, uint32_t

# Return values of the extractors. A packet is metered only when the result
# is NF_IPV4 or NF_IPV6; the others are counted by the caller and dropped.
cdef enum:
    NF_NOT_IP = 0           # ARP, LLDP, Ethernet over MPLS, ...
    NF_IPV4 = 4
    NF_IPV6 = 6
    NF_MALFORMED = -1       # an IP header that cannot be read as one
    NF_TRUNCATED = -2       # the IP header is cut short by the snap length

# nf_pkt.status bits: the packet is metered, but something is missing.
cdef enum:
    NF_ST_NO_TRANSPORT = 1  # a transport header was expected but is not
                            # all there; its fields are left zero
    NF_ST_FRAGMENT = 2      # a non-first fragment: no transport header

# One packet's values. Every field named after an information element holds
# that element's value in network byte order, at its IANA default length,
# exactly as it is exported: the flow cache copies key and first-packet
# fields by offset and width, and the encoder copies them to the wire
# unchanged. Fields that do not apply to the packet are zero, which is the
# value they are exported with (RFC 7012 leaves it to the record whether an
# element is present; a 5-tuple record keys ICMP with zero ports).
cdef struct nf_pkt:
    uint8_t protocolIdentifier                  # 4
    uint8_t ipClassOfService                    # 5
    uint8_t tcpControlBits[2]                   # 6
    uint8_t sourceTransportPort[2]              # 7
    uint8_t sourceIPv4Address[4]                # 8
    uint8_t destinationTransportPort[2]         # 11
    uint8_t destinationIPv4Address[4]           # 12
    uint8_t sourceIPv6Address[16]               # 27
    uint8_t destinationIPv6Address[16]          # 28
    uint8_t flowLabelIPv6[4]                    # 31
    uint8_t icmpTypeCodeIPv4[2]                 # 32
    uint8_t sourceMacAddress[6]                 # 56
    uint8_t vlanId[2]                           # 58
    uint8_t ipVersion                           # 60
    uint8_t destinationMacAddress[6]            # 80
    uint8_t icmpTypeCodeIPv6[2]                 # 139
    uint8_t icmpTypeIPv4                        # 176
    uint8_t icmpCodeIPv4                        # 177
    uint8_t icmpTypeIPv6                        # 178
    uint8_t icmpCodeIPv6                        # 179
    uint8_t udpSourcePort[2]                    # 180
    uint8_t udpDestinationPort[2]               # 181
    uint8_t tcpSourcePort[2]                    # 182
    uint8_t tcpDestinationPort[2]               # 183
    uint8_t tcpSequenceNumber[4]                # 184
    uint8_t tcpAcknowledgementNumber[4]         # 185
    uint8_t tcpWindowSize[2]                    # 186
    uint8_t tcpUrgentPointer[2]                 # 187
    uint8_t tcpHeaderLength                     # 188
    uint8_t ipHeaderLength                      # 189
    uint8_t totalLengthIPv4[2]                  # 190
    uint8_t payloadLengthIPv6[2]                # 191
    uint8_t ipTTL                               # 192
    uint8_t nextHeaderIPv6                      # 193
    uint8_t ipDiffServCodePoint                 # 195
    uint8_t ipPrecedence                        # 196
    uint8_t fragmentFlags                       # 197
    # Native values for the meter itself.
    uint32_t octets         # IP header(s) and payload (octetDeltaCount)
    uint32_t in_ifindex     # NFLOG only: the input and output interfaces
    uint32_t out_ifindex    #   the kernel gave; 0 when it gave none
    uint8_t tcp_end         # FIN or RST is set
    uint8_t status          # NF_ST_* bits
    uint8_t local_origin    # from the NFLOG front end: sent by this host

cdef int nf_extract_ether(const uint8_t *p, uint32_t caplen,
                          uint32_t wirelen, nf_pkt *out) noexcept nogil
cdef int nf_extract_nflog(const uint8_t *p, uint32_t caplen,
                          uint32_t wirelen, nf_pkt *out) noexcept nogil
cdef int nf_extract_ip(const uint8_t *p, uint32_t caplen,
                       uint32_t wirelen, nf_pkt *out) noexcept nogil
