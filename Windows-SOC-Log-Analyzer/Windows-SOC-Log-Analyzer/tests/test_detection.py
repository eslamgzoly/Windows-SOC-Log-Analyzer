import sys
import unittest
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from main import detect_brute_force


class DetectionTests(unittest.TestCase):
    def make_event(self, minute, event_id="4625", ip="203.0.113.25", username="admin"):
        return {
            "timestamp": datetime(2026, 11, 29, 10, 0, 0) + timedelta(minutes=minute),
            "event_id": event_id,
            "username": username,
            "source_ip": ip,
            "status": "Failed" if event_id == "4625" else "Success",
        }

    def test_five_failures_within_window_trigger_alert(self):
        events = [self.make_event(i) for i in range(5)]
        self.assertEqual(len(detect_brute_force(events)), 1)

    def test_four_failures_do_not_trigger_default_alert(self):
        events = [self.make_event(i) for i in range(4)]
        self.assertEqual(detect_brute_force(events), [])

    def test_successful_logons_are_not_counted(self):
        events = [self.make_event(i, event_id="4624") for i in range(6)]
        self.assertEqual(detect_brute_force(events), [])

    def test_different_accounts_are_grouped_separately(self):
        events = [self.make_event(i, username="admin") for i in range(3)]
        events += [self.make_event(i, username="guest") for i in range(3)]
        self.assertEqual(detect_brute_force(events), [])

    def test_custom_threshold(self):
        events = [self.make_event(i) for i in range(3)]
        self.assertEqual(len(detect_brute_force(events, threshold=3)), 1)


if __name__ == "__main__":
    unittest.main()
