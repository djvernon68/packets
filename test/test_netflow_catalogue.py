"""The information element catalogue against the IANA registry, and the
NTP timestamp types of elements 154-157.

RFC 7011 section 6.1.9 encodes dateTimeMicroseconds (154/155) and
dateTimeNanoseconds (156/157) as NTP timestamps: 32 bits of seconds since
1900-01-01 and a 32 bit binary fraction. They decode to integers since the
Unix epoch, in microseconds or nanoseconds. Before 2.4.7 the catalogue read
154/155 as plain integers, named 156/157 after the delta elements that IANA
numbers 158/159, and had no 158/159 at all.
"""
import csv
import os
import struct
import unittest

from packets.protos import netflow
from packets.protos.netflow import IPFIXHeader, Netflow, \
    NetflowDecodeContext, NetflowFlowSet, NetflowTemplate, \
    NetflowTemplateField, INFORMATION_ELEMENTS, NTP_UNIX_EPOCH_OFFSET

REGISTRY = os.path.join(os.path.dirname(__file__), 'data',
                        'iana_ipfix_subset.csv')

# How each catalogue type may correspond to an IANA abstract data type.
# dateTimeSeconds and dateTimeMilliseconds are plain unsigned integers on
# the wire, so 'unsigned' decodes them correctly.
TYPE_MAP = {
    'unsigned': {'unsigned8', 'unsigned16', 'unsigned32', 'unsigned64',
                 'dateTimeSeconds', 'dateTimeMilliseconds'},
    'ipv4': {'ipv4Address'},
    'ipv6': {'ipv6Address'},
    'mac': {'macAddress'},
    'string': {'string'},
    'datetime_us': {'dateTimeMicroseconds'},
    'datetime_ns': {'dateTimeNanoseconds'},
}

# Deprecated by IANA but still sent by NetFlow v9 exporters (RFC 3954 field
# types 34 and 35), so the decoder keeps them.
DEPRECATED_KEPT = {34, 35}

UNIX0 = NTP_UNIX_EPOCH_OFFSET
T = 1700000000                     # 2023-11-14T22:13:20Z


def ntp(seconds, fraction):
    return struct.pack('!II', seconds, fraction)


def read_registry():
    with open(REGISTRY, newline='') as handle:
        lines = [line for line in handle if not line.startswith('#')]
    return {int(row['ElementID']): row for row in csv.DictReader(lines)}


class TestCatalogueMatchesIANA(unittest.TestCase):

    def test_every_catalogue_entry_matches_the_registry(self):
        registry = read_registry()
        self.assertEqual(sorted(registry), sorted(INFORMATION_ELEMENTS))
        for element_id, (name, data_type) in INFORMATION_ELEMENTS.items():
            row = registry[element_id]
            with self.subTest(element_id=element_id):
                self.assertEqual(row['Name'], name)
                self.assertIn(row['Abstract Data Type'], TYPE_MAP[data_type])
                if element_id not in DEPRECATED_KEPT:
                    self.assertEqual(row['Status'], 'current')

    def test_timestamp_and_delta_elements(self):
        self.assertEqual(INFORMATION_ELEMENTS[154],
                         ('flowStartMicroseconds', 'datetime_us'))
        self.assertEqual(INFORMATION_ELEMENTS[155],
                         ('flowEndMicroseconds', 'datetime_us'))
        self.assertEqual(INFORMATION_ELEMENTS[156],
                         ('flowStartNanoseconds', 'datetime_ns'))
        self.assertEqual(INFORMATION_ELEMENTS[157],
                         ('flowEndNanoseconds', 'datetime_ns'))
        self.assertEqual(INFORMATION_ELEMENTS[158],
                         ('flowStartDeltaMicroseconds', 'unsigned'))
        self.assertEqual(INFORMATION_ELEMENTS[159],
                         ('flowEndDeltaMicroseconds', 'unsigned'))
        field = NetflowTemplateField(156, 8)
        self.assertEqual(field.name, 'flowStartNanoseconds')
        self.assertEqual(field.data_type, 'datetime_ns')


class TestNTPTimestamps(unittest.TestCase):

    def setUp(self):
        self.template = NetflowTemplate(
            300, [NetflowTemplateField(154, 8),
                  NetflowTemplateField(155, 8),
                  NetflowTemplateField(156, 8),
                  NetflowTemplateField(157, 8),
                  NetflowTemplateField(158, 4),
                  NetflowTemplateField(159, 4)], version=10)

    def body(self, us_start, us_end, ns_start, ns_end, d_start=5, d_end=9):
        return (us_start + us_end + ns_start + ns_end +
                struct.pack('!II', d_start, d_end))

    def decode(self, body):
        record, offset, valid = self.template.codec_plan.decode(
            body, 0, self.template)
        self.assertTrue(valid)
        self.assertEqual(offset, len(body))
        return record

    def decode_both(self, body):
        """Decode with the compiled plan and the interpreted decoder, which
        must agree."""
        record = self.decode(body)
        interpreted, _, valid = netflow._decode_interpreted(
            self.template, body, 0)
        self.assertTrue(valid)
        for key in ('flowStartMicroseconds', 'flowEndMicroseconds',
                    'flowStartNanoseconds', 'flowEndNanoseconds',
                    'flowStartDeltaMicroseconds',
                    'flowEndDeltaMicroseconds'):
            self.assertEqual(record.fields[key], interpreted.fields[key],
                             key)
        return record

    def test_known_values(self):
        record = self.decode_both(self.body(
            ntp(UNIX0, 0),                        # the Unix epoch
            ntp(UNIX0 + T, 0x80000000),           # half a second
            ntp(UNIX0 + T, 0x80000000),
            ntp(UNIX0 + T, 0xFFFFFFFF)))          # just under a second
        fields = record.fields
        self.assertEqual(fields['flowStartMicroseconds'], 0)
        self.assertEqual(fields['flowEndMicroseconds'], T * 10**6 + 500000)
        self.assertEqual(fields['flowStartNanoseconds'],
                         T * 10**9 + 500000000)
        self.assertEqual(fields['flowEndNanoseconds'], T * 10**9 + 999999999)
        self.assertEqual(fields['flowStartDeltaMicroseconds'], 5)
        self.assertEqual(fields['flowEndDeltaMicroseconds'], 9)

    def test_fraction_near_one_never_reaches_the_next_second(self):
        record = self.decode_both(self.body(
            ntp(UNIX0 + T, 0xFFFFFFFF), ntp(UNIX0 + T, 0xFFFFF800),
            ntp(UNIX0 + T, 0xFFFFFFFF), ntp(UNIX0 + T, 0xFFFFFFFE)))
        self.assertEqual(record.fields['flowStartMicroseconds'],
                         T * 10**6 + 999999)
        self.assertEqual(record.fields['flowEndMicroseconds'],
                         T * 10**6 + 999999)
        self.assertEqual(record.fields['flowStartNanoseconds'],
                         T * 10**9 + 999999999)
        self.assertEqual(record.fields['flowEndNanoseconds'],
                         T * 10**9 + 999999999)

    def test_microseconds_ignore_the_low_eleven_fraction_bits(self):
        record = self.decode_both(self.body(
            ntp(UNIX0 + T, 0x80000000), ntp(UNIX0 + T, 0x800007FF),
            ntp(UNIX0, 0), ntp(UNIX0, 0)))
        self.assertEqual(record.fields['flowStartMicroseconds'],
                         record.fields['flowEndMicroseconds'])

    def test_era_bounds(self):
        record = self.decode_both(self.body(
            ntp(0, 0), ntp(0xFFFFFFFF, 0), ntp(0, 0), ntp(0xFFFFFFFF, 0)))
        self.assertEqual(record.fields['flowStartMicroseconds'],
                         -UNIX0 * 10**6)
        self.assertEqual(record.fields['flowEndMicroseconds'],
                         (0xFFFFFFFF - UNIX0) * 10**6)
        self.assertEqual(record.fields['flowStartNanoseconds'],
                         -UNIX0 * 10**9)
        self.assertEqual(record.fields['flowEndNanoseconds'],
                         (0xFFFFFFFF - UNIX0) * 10**9)

    def test_lookup_by_name_and_identity(self):
        record = self.decode(self.body(
            ntp(UNIX0 + T, 0), ntp(UNIX0 + T + 1, 0),
            ntp(UNIX0 + T, 0), ntp(UNIX0 + T + 2, 0)))
        expected = {154: T * 10**6, 155: (T + 1) * 10**6,
                    156: T * 10**9, 157: (T + 2) * 10**9, 158: 5, 159: 9}
        for element_id, value in expected.items():
            name = INFORMATION_ELEMENTS[element_id][0]
            self.assertEqual(record.fields[name], value)
            self.assertEqual(record.fields[(0, element_id)], value)

    def test_unchanged_record_round_trips_byte_exact(self):
        # Non-zero low bits in a microseconds fraction are not part of the
        # value, but an unedited record still writes back what it read.
        body = self.body(ntp(UNIX0 + T, 0x123457FF), ntp(UNIX0 + T, 0x7FF),
                         ntp(UNIX0 + T, 0x89ABCDEF), ntp(UNIX0 + T, 1))
        self.assertEqual(self.decode(body).pkt2net({}), body)

    def test_edit_encode_decode_round_trip(self):
        record = self.decode(self.body(
            ntp(UNIX0, 0), ntp(UNIX0, 0), ntp(UNIX0, 0), ntp(UNIX0, 0)))
        cases = [
            ('flowStartMicroseconds', T * 10**6),
            ('flowEndMicroseconds', T * 10**6 + 999999),
            ('flowStartNanoseconds', T * 10**9 + 1),
            ('flowEndNanoseconds', T * 10**9 + 999999999),
        ]
        for microsecond in (0, 1, 477, 499999, 500000, 999998, 999999):
            cases.append(('flowStartMicroseconds', T * 10**6 + microsecond))
        for nanosecond in (0, 1, 232, 233, 499999999, 999999998):
            cases.append(('flowStartNanoseconds', T * 10**9 + nanosecond))
        cases.append(('flowStartMicroseconds', -1))           # 1969
        cases.append(('flowStartNanoseconds', -UNIX0 * 10**9))  # 1900
        for key, value in cases:
            with self.subTest(key=key, value=value):
                record.fields[key] = value
                wire = record.pkt2net({})
                self.assertEqual(self.decode(wire).fields[key], value)

    def test_encoded_microseconds_have_zero_low_bits(self):
        record = self.decode(self.body(
            ntp(UNIX0, 0), ntp(UNIX0, 0), ntp(UNIX0, 0), ntp(UNIX0, 0)))
        for microsecond in range(0, 1000000, 7919):
            record.fields['flowStartMicroseconds'] = T * 10**6 + microsecond
            wire = record.pkt2net({})
            seconds, fraction = struct.unpack('!II', wire[:8])
            self.assertEqual(seconds, UNIX0 + T)
            self.assertEqual(fraction & 0x7FF, 0, microsecond)

    def test_out_of_era_value_is_refused(self):
        record = self.decode(self.body(
            ntp(UNIX0, 0), ntp(UNIX0, 0), ntp(UNIX0, 0), ntp(UNIX0, 0)))
        record.fields['flowStartNanoseconds'] = (0x100000000 - UNIX0) * 10**9
        with self.assertRaises(ValueError):
            record.pkt2net({})
        record.fields['flowStartNanoseconds'] = -UNIX0 * 10**9 - 1
        with self.assertRaises(ValueError):
            record.pkt2net({})

    def test_wrong_length_timestamp_stays_raw(self):
        template = NetflowTemplate(301, [NetflowTemplateField(154, 4)],
                                   version=10)
        body = b'\x01\x02\x03\x04'
        record, _, valid = template.codec_plan.decode(body, 0, template)
        self.assertTrue(valid)
        self.assertEqual(record.fields['flowStartMicroseconds'], body)
        self.assertEqual(record.pkt2net({}), body)

    def test_ipfix_message_round_trip(self):
        context = NetflowDecodeContext()
        template_packet = Netflow(
            header=IPFIXHeader(export_time=T, sequence=1,
                               observation_domain_id=7),
            flowsets=[NetflowFlowSet(set_id=2, templates=[self.template],
                                     version=10)])
        template_wire = template_packet.pkt2net({'update': 1})
        Netflow(template_wire, context=context, exporter='192.0.2.1')

        body = self.body(ntp(UNIX0 + T, 0x40000000), ntp(UNIX0 + T + 3, 0),
                         ntp(UNIX0 + T, 0x40000000), ntp(UNIX0 + T + 3, 0))
        data_set = struct.pack('!HH', 300, 4 + len(body)) + body
        data_wire = (struct.pack('!HHIII', 10, 16 + len(data_set), T, 2, 7) +
                     data_set)
        packet = Netflow(data_wire, context=context, exporter='192.0.2.1')
        fields = packet.records[0].fields
        self.assertEqual(fields['flowStartMicroseconds'], T * 10**6 + 250000)
        self.assertEqual(fields['flowEndNanoseconds'], (T + 3) * 10**9)
        self.assertEqual(packet.pkt2net({}), data_wire)


class TestNetflowV9Nanoseconds(unittest.TestCase):

    def test_v9_template_with_156_and_157(self):
        context = NetflowDecodeContext()
        template_body = struct.pack('!HHHHHHHH', 256, 3, 8, 4, 156, 8,
                                    157, 8)
        template_wire = (struct.pack('!HHIIII', 9, 1, 100, T, 10, 42) +
                         struct.pack('!HH', 0, 4 + len(template_body)) +
                         template_body)
        data_body = (b'\xc0\x00\x02\x01' + ntp(UNIX0 + T, 0x80000000) +
                     ntp(UNIX0 + T + 1, 0))
        data_wire = (struct.pack('!HHIIII', 9, 1, 101, T, 11, 42) +
                     struct.pack('!HH', 256, 4 + len(data_body)) + data_body)

        Netflow(template_wire, context=context, exporter='198.51.100.1')
        packet = Netflow(data_wire, context=context, exporter='198.51.100.1')
        fields = packet.records[0].fields
        self.assertEqual(fields['sourceIPv4Address'], '192.0.2.1')
        self.assertEqual(fields['flowStartNanoseconds'],
                         T * 10**9 + 500000000)
        self.assertEqual(fields[(0, 156)], T * 10**9 + 500000000)
        self.assertEqual(fields['flowEndNanoseconds'], (T + 1) * 10**9)
        self.assertNotIn('flowStartDeltaMicroseconds', fields)
        self.assertEqual(packet.pkt2net({}), data_wire)


if __name__ == '__main__':
    unittest.main()
