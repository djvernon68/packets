# cython: language_level=3

# Copyright (c) 2019-2026 Riverbed Technology, Inc.
#
# This software is licensed under the terms and conditions of the MIT License
# accompanying the software ("License").  This software is distributed "AS IS"
# as set forth in the License.

from libc.stdint cimport uint16_t

from packets.core.inetpkt cimport PKT
from packets.core.pcap cimport PCAPBase, pcap_pkthdr_t

cdef:
    uint16_t ERRBUF_SIZE
    unsigned char PLOAD_F_LEN

cdef:
    object offset_re
    dict known_fields
    char NOT_FOUND

cdef class Frame:
    cdef:
        double ts
        pcap_pkthdr_t hdr

    cpdef object get_field_val(self, str field)

cdef class _FieldDescriptor:
    cdef:
        int layer_index
        unsigned char field_id
        str field_name

cdef class PcapQuery:
    cdef:
        str srcname
        bint use_device
        PCAPBase reader
        bint live
        public dict fields
        dict l7_ports
        public list layer_order, wshark_fields
        list field_descriptors
        public object stop_event, decode_context
        bint _skip_decode
        # See PcapQuery._decode: whether a decoder exception is counted
        # rather than raised, and how many frames, and which error last, did
        # not decode in full.
        bint _count_errors
        public Py_ssize_t decode_errors
        public object last_decode_error

    cdef tuple _extract_row(self, list layers)

    cdef bytes _read(self, double *ts, pcap_pkthdr_t *hdr, int *status)

    cdef list _layers(self, bytes pkt, double ts, pcap_pkthdr_t *hdr)

    cdef PKT _decode(self, bytes pkt)

    cpdef bint fields_supported(self, list field_names)

    cpdef dict show_fields(self)
