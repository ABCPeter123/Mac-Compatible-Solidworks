import unittest
from scripts.held_native_window_binding import bound_id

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
