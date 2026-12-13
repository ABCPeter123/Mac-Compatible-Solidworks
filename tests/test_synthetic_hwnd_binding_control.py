import unittest
from scripts.synthetic_hwnd_binding_control import matches, apply_events

class BindingTests(unittest.TestCase):
    def test_exact_pair_and_duplicate(self):
        self.assertTrue(matches((10,20),(99,100,200),[(99,10,100),(99,20,200),(99,10,100)]))
    def test_reject_wrong_or_conflicting_mapping(self):
        for rows in ([(99,10,200),(99,20,100)],[(99,10,100)],[(98,10,100),(98,20,200)],
                     [(99,10,100),(99,20,200),(99,10,300)]):
            self.assertFalse(matches((10,20),(99,100,200),rows))
    def test_reject_non_distinct(self):
        self.assertFalse(matches((10,10),(99,100,200),[]))
        self.assertFalse(matches((10,20),(99,100,100),[]))

class PeerLifecycleTests(unittest.TestCase):
    def test_wrong_peer_cannot_remove_live_window(self):
        rows = [(99,b"ADD",10,100),(99,b"ADD",20,200),(98,b"REMOVE",20,200)]
        self.assertEqual(apply_events(rows,99,(10,20)),{10:100,20:200})
        rows.append((99,b"REMOVE",20,200))
        self.assertEqual(apply_events(rows,99,(10,20)),{10:100})
        rows.append((99,b"REMOVE",10,100))
        self.assertEqual(apply_events(rows,99,(10,20)),{})
    def test_conflicting_add_and_stale_remove_rejected(self):
        for extra in ((99,b"ADD",10,101),(99,b"REMOVE",10,101),(99,b"REMOVE",20,200)):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                apply_events([(99,b"ADD",10,100),extra],99,(10,20))
    def test_unrelated_handle_ignored(self):
        self.assertEqual(apply_events([(99,b"ADD",30,300)],99,(10,20)),{})
