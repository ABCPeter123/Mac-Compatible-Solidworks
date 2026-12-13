import unittest
from scripts.synthetic_hwnd_binding_control import matches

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
