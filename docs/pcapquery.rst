packets.query.pcap_query API
============================

pcap_query provides a class to enable quick queryies over Ethernet packets in
a PCAP file. The query is extensible with additional
packets.core.inetpkt.PKT based packet classes.

In order to be compatible with PcapQuery a PKT based class must be a layer 7
protocol and implement the query_info() and default_ports() classmethod
methods and also implement the get_field_val(field_name) instance method.
Field names are ``str`` and are registered and looked up in full; there is no
limit on their length. Adding support for PKT based classes at other levels
would require submitting changes to Ethernet or IP classes. And that is
something, for the record, that we encourage. Please see the packets tutorial
for info.

A PcapQuery reads from exactly one source, named by either ``filename`` or
``devicename``. Results can be taken all at once with ``query()`` or one row at
a time by iterating the object.

The two sources end differently, and deliberately so. A file query stops at the
end of the file. A live query does not stop because the wire went quiet: a read
that times out without a packet is not the end of the capture, so both
``query()`` and the iterator wait for the next one. A live query is ended by
``endtime``, by ``num_packets``, or by setting the ``stop_event`` passed to the
constructor -- which is the only one of the three available to another thread.

``num_packets`` is a maximum number of rows, and 0 means no limit. Before
2.1.2 it returned one row more than asked for.

By default a frame that a decoder rejects raises, and the exception ends the
query: a caller who asked for a decoded field is told that one frame could not
supply it. A capture of real traffic will eventually hold such a frame,
though -- a body cut short, a record a Layer-7 decoder does not handle, a
packet that is simply malformed -- and for a long-running query, above all a
live one, ``on_decode_error='count'`` is usually what is wanted. The frame is
then decoded again without Layer-7 ports, so its row still carries its Layer 2
to 4 fields and has ``None`` for its Layer-7 fields; a frame that IP or TCP
itself rejects has only its frame fields. Each one adds one to
``decode_errors``, and the exception is kept in ``last_decode_error``, so the
query can report how many frames it could not fully read. ``Ethernet()`` and
the other packet classes raise either way; this is the query's policy, not the
decoders'. A ``TypeError``, which means a bad ``l7_ports`` or ``pkt_classes``
argument, is never counted.

A ``devicename`` query also has ``stats()``, libpcap's packets received and
dropped counters for the capture; see
:py:meth:`PCAPSocket.stats <packets.core.pcap.PCAPSocket.stats>`.

``snaplen`` applies to ``devicename`` queries only, and is passed to
:py:class:`PCAPSocket <packets.core.pcap.PCAPSocket>`, which resolves the
default of 0 to libpcap's maximum. See the pcap API page.

A ``filename`` that cannot be read raises ``ValueError`` naming that file.
Before 2.1.2 the message formatted the device name, which is unset on that
branch, so it read "Could not open None for reading".

.. currentmodule:: packets.query.pcap_query

:py:class:`PcapQuery` Class
----------------------------

.. autoclass:: PcapQuery
    :members:

    .. automethod:: __init__(filename='', devicename='', wshark_fields=[], pkt_classes=[], l7_ports={}, bpf_filter='', snaplen=0, promisc=1, to_ms=50, stop_event=None, on_decode_error='raise')
    .. automethod:: query(starttime=0.0, endtime=0.0, num_packets=0, dataframe=0)
    .. automethod:: show_fields
    .. automethod:: fields_supported(field_names)