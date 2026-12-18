import unittest

from scripts.solidworks_delegated_setup_trial import parse_observation


def packet(manager="OBSERVED", root="ZERO", cleanup="HELD_PROCESSES_REAPED", failure=None):
    lines = [f"SWCOMPAT_DELEGATED_MANAGER={manager}",
             f"SWCOMPAT_DELEGATED_ROOT_EXIT={root}",
             f"SWCOMPAT_DELEGATED_HELD_CLEANUP={cleanup}"]
    if failure is not None:
        lines.append(f"SWCOMPAT_DELEGATED_FAILURE={failure}")
    return ("\n".join(lines) + "\n").encode("ascii")


class DelegatedObservationTests(unittest.TestCase):
    def test_valid_observations(self):
        for state in ("OBSERVED", "AMBIGUOUS", "NOT_OBSERVED"):
            result = parse_observation(packet(manager=state), 0)
            self.assertEqual(result["manager"], state)
            self.assertIsNone(result["failure"])

    def test_failure_is_categorical(self):
        result = parse_observation(packet("UNAVAILABLE", "UNKNOWN", "HELD_PROCESSES_REAPED",
                                          "JOB_ASSIGN"), 1)
        self.assertEqual(result["failure"], "JOB_ASSIGN")
        self.assertEqual(parse_observation(packet("OBSERVED", cleanup="UNVERIFIED"), 1)
                         ["held_cleanup"], "UNVERIFIED")

    def test_rejects_malformed_or_inconsistent_evidence(self):
        for raw, code in ((b"", 0), (packet() + b"extra\n", 0),
                          (packet() + b"SWCOMPAT_DELEGATED_MANAGER=OBSERVED\n", 0),
                          (packet("UNAVAILABLE"), 0), (packet(failure="JOB_ASSIGN"), 1),
                          (packet("UNAVAILABLE", failure="PRIVATE_PATH"), 1),
                          (packet(), 1), (packet(), 2), (b"\xff" * 1025, 1)):
            with self.subTest(code=code):
                with self.assertRaises(ValueError):
                    parse_observation(raw, code)


if __name__ == "__main__":
    unittest.main()
