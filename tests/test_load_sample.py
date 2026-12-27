import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from eval.load_sample import cpu_ticks, report, role_of  # noqa: E402


class LoadSample(unittest.TestCase):
    def test_role(self):
        self.assertEqual(role_of("python3 /usr/bin/osken-manager sdn.l2_switch"), "SDN 컨트롤러")
        self.assertIsNone(role_of("bash run_demo.sh capture/live.py"))
        self.assertIsNone(role_of("python3 -m http.server"))

    def test_ticks_with_spaces_in_name(self):
        self.assertEqual(cpu_ticks("12 (a b) c) S 1 2 3 4 5 6 7 8 9 10 70 30 0 0"), 100)

    def test_report(self):
        rows = [{"role": "SDN 컨트롤러", "cpu": c, "mb": 50 + c} for c in (1.0, 2.0, 9.0)]
        self.assertIn("| SDN 컨트롤러 | 2.0% | 2.0% | 9.0% | 59 | 3 |", report(rows))


if __name__ == "__main__":
    unittest.main()
