import json
import unittest
from pathlib import Path
from wifi_sniffer.analyze import analyze_capture
from wifi_sniffer.capture import read_capture
from wifi_sniffer.decode import _radiotap

samples = Path(__file__).resolve().parents[1] / 'examples'
trace = samples.parent / 'captures/mesh_assoc_truncated.pcapng'

@unittest.skipUnless(trace.exists(), "Optional upstream sample required")
class MeshReplay(unittest.TestCase):
    def test_replay(self):
        self.assertEqual(analyze_capture(trace), json.loads((samples/'real_mesh_report.json').read_text()))

    def test_retry_pair(self):
        a,b = read_capture(trace)[14:16]
        first,second = [_radiotap(p.data)[0] for p in (a,b)]
        self.assertEqual(first[22:24],second[22:24])
        self.assertEqual(first[1] ^ second[1],8)
        self.assertAlmostEqual(b.time-a.time,0.001608,places=6)
