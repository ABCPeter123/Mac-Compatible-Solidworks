import unittest
from scripts.held_native_window_binding import bound_id, peer_events, parse_event, fence_events, evidence_mismatches

class HeldBindingTests(unittest.TestCase):
    def test_exact_owner_and_handle(self):
        rows=[(99,b"ADD",10,100),(98,b"ADD",10,200),(99,b"ADD",20,300)]
        self.assertEqual(bound_id(rows,99,10),100)
        self.assertIsNone(bound_id(rows,99,30))
    def test_destroyed_and_reused_rejected(self):
        for rows in ([(99,b"ADD",10,100),(99,b"REMOVE",10,100)],
                     [(99,b"ADD",10,100),(99,b"REMOVE",10,100),(99,b"ADD",10,100)]):
            with self.assertRaises(ValueError):
                bound_id(rows,99,10)
    def test_conflict_rejected(self):
        with self.assertRaises(ValueError):
            bound_id([(99,b"ADD",10,100),(99,b"ADD",10,101)],99,10)

class SequenceTests(unittest.TestCase):
    def test_independent_peer_sequences(self):
        rows=[(99,1,b"ADD",10,100),(98,7,b"ADD",10,999),(99,2,b"ADD",20,200)]
        self.assertEqual(peer_events(rows,99),[(99,b"ADD",10,100),(99,b"ADD",20,200)])
    def test_gap_replay_and_reorder(self):
        for sequence in ((2,), (1,3),(1,1),(1,2,1)):
            with self.subTest(sequence=sequence), self.assertRaises(ValueError):
                peer_events([(99,s,b"ADD",10,100) for s in sequence],99)
    def test_frame_bounds(self):
        self.assertEqual(parse_event(b"1,ADD,10,100\n"),(1,b"ADD",10,100))
        for packet in (b"0,ADD,10,100\n",b"129,ADD,10,100\n",b"1,ADD,10,4294967296\n",
                       b"1,REMOVE,10,100\nX",b"1,ADD,10,100"):
            with self.subTest(packet=packet),self.assertRaises(ValueError):
                parse_event(packet)

class FenceTests(unittest.TestCase):
    def test_fresh_fence_and_prior_mapping(self):
        rows=[(99,1,b"ADD",10,100),(99,2,b"TICK",0,0),
              (98,1,b"FENCE",55,0),(99,3,b"FENCE",55,0)]
        self.assertEqual(fence_events(rows,99,55,2),[(99,b"ADD",10,100)])
        self.assertIsNone(fence_events(rows,99,56,2))
        self.assertIsNone(fence_events(rows,99,55,3))
        self.assertIsNone(fence_events(rows[:-1],99,55,2))
    def test_gap_or_repeated_fence(self):
        for rows in ([(99,1,b"ADD",10,100),(99,3,b"FENCE",55,0)],
                     [(99,1,b"FENCE",55,0),(99,2,b"FENCE",55,0)]):
            with self.assertRaises(ValueError):
                fence_events(rows,99,55,0)
    def test_destroyed_window_at_fence(self):
        rows=[(99,1,b"ADD",10,100),(99,2,b"REMOVE",10,100),(99,3,b"FENCE",55,0)]
        with self.assertRaises(ValueError):
            bound_id(fence_events(rows,99,55,1),99,10)
    def test_control_packet_fields(self):
        self.assertEqual(parse_event(b"2,TICK,0,0\n"),(2,b"TICK",0,0))
        self.assertEqual(parse_event(b"3,FENCE,55,0\n"),(3,b"FENCE",55,0))
        for row in (b"1,TICK,1,0\n",b"1,FENCE,0,0\n",b"1,FENCE,1,1\n",b"1,ADD,0,1\n"):
            with self.assertRaises(ValueError):
                parse_event(row)

class EvidenceTests(unittest.TestCase):
    def test_exact_evidence_not_weakened(self):
        expected={"census":{"examined":2,"mapped":2,"pushbuttons":1,"enabled":1},
                  "root_exit":"ZERO","cleanup":"PREFIX_REAPED"}
        self.assertEqual(evidence_mismatches(expected,expected),())
        for field,value in (("census",None),("census",{"examined":2,"mapped":1,"pushbuttons":1,"enabled":1}),
                            ("root_exit","TIMEOUT"),("cleanup","UNVERIFIED")):
            self.assertEqual(evidence_mismatches({**expected,field:value},expected),(field,))
