import unittest
from scripts.held_native_window_binding import bound_id, peer_events, parse_event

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
