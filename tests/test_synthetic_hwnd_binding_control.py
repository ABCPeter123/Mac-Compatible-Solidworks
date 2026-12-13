import unittest
import socket
import threading
from scripts.synthetic_hwnd_binding_control import matches, apply_events, receive_frame, pair_failure_category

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

class AcknowledgedFrameTests(unittest.TestCase):
    def test_sender_kept_open_until_ack(self):
        server, client = socket.socketpair()
        with server, client:
            server.settimeout(2)
            client.settimeout(2)
            acks = []
            def send():
                client.sendall(b"ADD,10,100\n")
                acks.append(client.recv(1))
                client.shutdown(socket.SHUT_WR)
            worker = threading.Thread(target=send)
            worker.start()
            try:
                self.assertEqual(receive_frame(server),(b"ADD",10,100))
            finally:
                worker.join(3)
            self.assertEqual(acks,[b"A"])
    def test_reject_trailing_data_after_ack(self):
        server, client = socket.socketpair()
        with server, client:
            server.settimeout(2)
            client.sendall(b"REMOVE,10,100\nX")
            client.shutdown(socket.SHUT_WR)
            with self.assertRaisesRegex(ValueError,"Trailing"):
                receive_frame(server)
    def test_reject_truncated_and_out_of_range(self):
        for data in (b"ADD,10,100", b"ADD,10,4294967296\n"):
            server, client = socket.socketpair()
            with server, client:
                server.settimeout(2)
                client.sendall(data)
                client.shutdown(socket.SHUT_WR)
                with self.assertRaises(ValueError):
                    receive_frame(server)

class PairFailureTests(unittest.TestCase):
    def test_fixed_failure_categories(self):
        good = b"SWCOMPAT_SYNTHETIC_HWND_PAIR=10,20\n"
        default = dict(exited=False, output=good, errors=b"", native=(99,100,200), events=[])
        for updates, expected in (
            (dict(exited=True, errors=b"SWCOMPAT_SYNTHETIC_FIXTURE_FAIL=READ\n"),"FIXTURE_READ"),
            (dict(exited=True, errors=b"arbitrary output"),"FIXTURE_EXITED"),
            (dict(errors=b"SWCOMPAT_SYNTHETIC_BINDING_TRANSPORT_FAILED\n"),"DRIVER_TRANSPORT"),
            (dict(output=b""),"PAIR_PACKET_MISSING"),
            (dict(native=None),"NATIVE_PAIR_MISSING"),
            ({},"NO_PEER_EVENTS"),
            (dict(events=[(98,b"ADD",10,100)]),"PEER_PID_MISMATCH"),
            (dict(events=[(99,b"ADD",10,100)]),"WINDOW_PAIR_MISMATCH"),
        ):
            with self.subTest(expected=expected):
                self.assertEqual(pair_failure_category(**{**default,**updates}),expected)
