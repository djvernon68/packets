# Copyright (c) 2026 Riverbed Technology, Inc.
#
# This software is licensed under the terms and conditions of the MIT License
# accompanying the software ("License").  This software is distributed "AS IS"
# as set forth in the License.

"""nfengine: a NetFlow v5 / v9 and IPFIX exporter built on packets.

Work in progress. So far this package holds the field table, the flow
meter (offline over pcap files, or live on Linux) and the encoders:

    fields.py     which catalogued information elements nfengine can put
                  in a flow record, where (``match``, ``collect`` or an
                  options record), and how each accumulated field
                  aggregates over a flow's packets
    extract.pyx   one pass over a packet (Ethernet, NFLOG or raw IP) that
                  fills a C struct with every per-packet field
    cache.pyx     the flow cache: hash table, expiry, and FlowCache, which
                  also meters pcap files
    export.pyx    the encoder: NetFlow v5, v9 and IPFIX messages from cache
                  entries, and the options records
    records.py    the built-in netflow-original record, template IDs, and
                  the options record layouts
    links.py      the host's interfaces over rtnetlink: reported ifIndex,
                  stacked interfaces, NIC features (Linux)
    capture.pyx   live capture: one nogil thread per interface (Linux)
    monitor.py    a running flow monitor: its captures, caches, export
                  streams and options records (Linux)

Names and wire types come from the decoder's catalogue,
``packets.protos.netflow.INFORMATION_ELEMENTS``, which stays the single
source for them; the table adds only what nfengine needs on top, and a test
keeps the two in step.
"""
