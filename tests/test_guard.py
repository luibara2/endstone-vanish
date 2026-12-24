import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / "src"))

from endstone_vanish.guard import GuardState, ProtocolGuard

TESTED = frozenset({2168, 2259})


class ProtocolGuardTests(unittest.TestCase):
    def test_tested_protocol_starts_verified(self):
        guard = ProtocolGuard(2168, TESTED)
        self.assertTrue(guard.usable)
        self.assertTrue(guard.is_tested_protocol)

    def test_unknown_protocol_pending_until_live_packet_parses(self):
        guard = ProtocolGuard(2200, TESTED)
        self.assertFalse(guard.usable)
        self.assertEqual(guard.state, GuardState.PENDING)
        self.assertTrue(guard.record_success())
        self.assertTrue(guard.usable)
        self.assertFalse(guard.record_success())

    def test_failure_latches_and_blocks_later_success(self):
        guard = ProtocolGuard(2200, TESTED)
        self.assertTrue(guard.record_failure("bad"))
        self.assertFalse(guard.record_failure("again"))
        self.assertFalse(guard.record_success())
        self.assertFalse(guard.usable)
        self.assertIn("2200", guard.admin_message())
        self.assertIn("bad", guard.admin_message())

    def test_tested_protocol_can_still_fail(self):
        guard = ProtocolGuard(2168, TESTED)
        guard.record_failure("layout changed")
        self.assertEqual(guard.state, GuardState.FAILED)
        self.assertFalse(guard.usable)


if __name__ == "__main__":
    unittest.main()
