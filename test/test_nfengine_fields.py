"""nfengine's field table against the decoder's catalogue and the IANA
registry.

``packets.nfengine.fields`` classifies every catalogued information element
into one of four groups and gives each accumulated field its aggregation
rule. Names and types live in the catalogue
(``packets.protos.netflow.INFORMATION_ELEMENTS``); these tests keep the
table from drifting away from it, and pin the rules that the standards
decide (RFC 7012 section 5 and the IANA descriptions), so that changing one
is a deliberate edit of a test as well as of the table.
"""
import struct
import unittest

from packets.nfengine.fields import COLLECT, FIELDS, FIELDS_BY_NAME, \
    MATCH, OPTIONS, VARIABLE_LENGTH, Group, Rule
from packets.protos.netflow import INFORMATION_ELEMENTS, NetflowTemplate, \
    NetflowTemplateField

from test_netflow_catalogue import TYPE_MAP, read_registry


def ids(predicate):
    return {eid for eid, spec in FIELDS.items() if predicate(spec)}


class TestTableMatchesCatalogue(unittest.TestCase):

    def test_every_catalogued_element_is_classified_once(self):
        self.assertEqual(sorted(FIELDS), sorted(INFORMATION_ELEMENTS))
        self.assertEqual(len(FIELDS_BY_NAME), len(FIELDS))
        for element_id, spec in FIELDS.items():
            self.assertEqual(spec.element_id, element_id)

    def test_names_and_types_agree_with_catalogue_and_registry(self):
        registry = read_registry()
        for element_id, spec in FIELDS.items():
            name, data_type = INFORMATION_ELEMENTS[element_id]
            with self.subTest(element_id=element_id):
                self.assertEqual(spec.name, name)
                self.assertEqual(spec.abstract_type,
                                 registry[element_id]['Abstract Data Type'])
                self.assertIn(spec.abstract_type, TYPE_MAP[data_type])
                self.assertIs(FIELDS_BY_NAME[name], spec)


class TestGroups(unittest.TestCase):

    def test_where_each_group_may_be_used(self):
        for spec in FIELDS.values():
            with self.subTest(element_id=spec.element_id):
                if spec.group is Group.KEY:
                    self.assertIn(MATCH, spec.uses)
                    self.assertLessEqual(spec.uses, {MATCH, COLLECT})
                    self.assertEqual(spec.rule is not None,
                                     COLLECT in spec.uses)
                elif spec.group is Group.ACCUMULATED:
                    self.assertEqual(spec.uses, {COLLECT})
                    self.assertIsNotNone(spec.rule)
                elif spec.group is Group.ENGINE:
                    self.assertTrue(spec.uses)
                    self.assertLessEqual(spec.uses, {COLLECT, OPTIONS})
                    self.assertIsNone(spec.rule)
                else:
                    self.assertIs(spec.group, Group.REJECTED)
                    self.assertEqual(spec.uses, frozenset())
                    self.assertTrue(spec.reason)
                if spec.group is not Group.REJECTED:
                    self.assertIsNone(spec.reason)

    def test_key_fields_usable_under_collect(self):
        # DSCP, precedence and the whole ToS byte are both: a key in one
        # record, a first-packet value in another.
        self.assertEqual(ids(lambda s: s.group is Group.KEY and
                             COLLECT in s.uses), {5, 195, 196})
        for element_id in (5, 195, 196):
            self.assertIs(FIELDS[element_id].rule, Rule.FIRST)

    def test_rejected_fields(self):
        self.assertEqual(
            ids(lambda s: s.group is Group.REJECTED),
            {9, 13, 29, 30, 44, 45,            # prefixes
             15, 62, 16, 17, 18, 63,           # next hops, BGP
             23, 24, 57, 59, 81,               # post-rewrite
             34, 35,                           # sampling
             147})                             # 802.11

    def test_options_record_fields(self):
        # Every scope and data field of the options records nfengine sends:
        # RFC 7011 sections 4.1-4.4 and the interface table.
        needed = {149, 143, 144, 130, 131, 145, 10,
                  40, 41, 42, 164, 323, 166, 167, 168, 173, 82, 83}
        self.assertLessEqual(needed, ids(lambda s: OPTIONS in s.uses))
        self.assertEqual(ids(lambda s: OPTIONS in s.uses) - needed,
                         {211, 212, 214, 215, 216, 217})
        # Options-only fields never appear in a data record.
        for element_id in (40, 41, 42, 82, 83, 143, 145, 164, 166, 167, 168,
                           173, 323):
            self.assertEqual(FIELDS[element_id].uses, {OPTIONS})


class TestRules(unittest.TestCase):

    def test_rules_other_than_first_packet(self):
        named = {eid: spec.rule for eid, spec in FIELDS.items()
                 if spec.rule not in (None, Rule.FIRST)}
        self.assertEqual(named, {
            1: Rule.SUM, 2: Rule.SUM,
            85: Rule.TOTAL, 86: Rule.TOTAL,
            6: Rule.OR,
            25: Rule.MIN, 52: Rule.MIN,
            26: Rule.MAX, 53: Rule.MAX,
            21: Rule.LAST, 151: Rule.LAST, 153: Rule.LAST, 155: Rule.LAST,
            157: Rule.LAST, 159: Rule.LAST,
        })

    def test_fragment_flags_is_first_packet_not_or(self):
        self.assertIs(FIELDS[197].rule, Rule.FIRST)

    def test_start_and_end_times_pair_up(self):
        for start, end in ((22, 21), (150, 151), (152, 153), (154, 155),
                           (156, 157), (158, 159)):
            with self.subTest(start=start):
                self.assertIs(FIELDS[start].rule, Rule.FIRST)
                self.assertIs(FIELDS[end].rule, Rule.LAST)
                self.assertEqual(FIELDS[start].abstract_type,
                                 FIELDS[end].abstract_type)


class TestLengths(unittest.TestCase):

    def test_default_lengths(self):
        cases = {4: 1, 7: 2, 10: 4, 1: 8, 8: 4, 27: 16, 56: 6, 150: 4,
                 152: 8, 154: 8, 156: 8, 82: VARIABLE_LENGTH}
        for element_id, length in cases.items():
            self.assertEqual(FIELDS[element_id].default_length, length,
                             element_id)
        for spec in FIELDS.values():
            self.assertIsInstance(spec.default_length, int)

    def test_reduced_size_only_for_wide_unsigned(self):
        # RFC 7011 section 6.2.
        self.assertTrue(FIELDS[1].reducible)          # unsigned64
        self.assertTrue(FIELDS[10].reducible)         # unsigned32
        self.assertTrue(FIELDS[7].reducible)          # unsigned16
        self.assertFalse(FIELDS[4].reducible)         # unsigned8
        self.assertFalse(FIELDS[8].reducible)         # ipv4Address
        self.assertFalse(FIELDS[152].reducible)       # dateTimeMilliseconds
        self.assertFalse(FIELDS[154].reducible)       # dateTimeMicroseconds


class TestNewCatalogueElementsDecode(unittest.TestCase):
    """The elements catalogued for nfengine decode by name and round-trip,
    like the rest of the catalogue."""

    def test_min_max_and_options_elements(self):
        layout = [(25, 8), (26, 8), (52, 1), (53, 1), (143, 4), (164, 8),
                  (166, 8), (167, 8), (168, 8), (173, 8), (323, 8)]
        values = [60, 1500, 63, 64, 7, 11, 12, 13, 14, 0b10110,
                  1700000000123]
        fmt = '!QQBBIQQQQQQ'
        template = NetflowTemplate(
            400, [NetflowTemplateField(eid, length) for eid, length in layout],
            version=10)
        body = struct.pack(fmt, *values)
        record, offset, valid = template.codec_plan.decode(body, 0, template)
        self.assertTrue(valid)
        self.assertEqual(offset, len(body))
        for (element_id, _), value in zip(layout, values):
            name = INFORMATION_ELEMENTS[element_id][0]
            self.assertEqual(record.fields[name], value, name)
            self.assertEqual(record.fields[(0, element_id)], value)
        self.assertEqual(record.pkt2net({}), body)


if __name__ == '__main__':
    unittest.main()
