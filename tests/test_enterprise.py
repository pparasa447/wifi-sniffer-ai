import json
import unittest
from pathlib import Path
from examples.enterprise import beacon, eap, frames, ie, make_pcap
from wifi_sniffer.capture import Packet
from wifi_sniffer.analyze import analyze_packets, analyze_capture


def report(*raw):
    return analyze_packets([Packet(i, i, 127, data) for i, data in enumerate(raw, 1)])


class EnterpriseTests(unittest.TestCase):
    def test_legacy_bands(self):
        features = report(*frames())["feature_evidence"]
        for name, refs in [("802.11a_compatible_rates", [2]), ("802.11b_compatible_rates", [1]),
                           ("802.11g_compatible_rates", [1]), ("HT_capabilities", [1, 2]),
                           ("VHT_capabilities", [2]), ("ERP_information", [1])]:
            self.assertEqual(features[name]["frame_refs"], refs)

    def test_no_legacy_ofdm_on_six_ghz(self):
        features = report(beacon(5975, [12, 24]))["feature_evidence"]
        self.assertFalse(any(k.startswith("802.11") for k in features))

    def test_wpa2_profiles(self):
        f = report(*frames())["feature_evidence"]
        self.assertEqual(f["WPA2_Personal_compatible"]["frame_refs"], [1])
        self.assertEqual(f["WPA2_Enterprise_compatible"]["frame_refs"], [2])
        self.assertIn("FT_mobility_domain", f)

    def test_cipher_and_akm_guards(self):
        for akm, cipher in [(1, 2), (8, 4), (99, 4)]:
            f = report(beacon(5180, [12], akm=akm, cipher=cipher))["feature_evidence"]
            self.assertFalse(any(k.startswith("WPA2_") for k in f))

    def test_standard_8021x(self):
        self.assertIn("WPA2_Enterprise_compatible", report(beacon(5180, [12]))["feature_evidence"])

    def test_outer_methods(self):
        rounds = report(*frames())["eap_rounds"]
        self.assertEqual([(r["method"], r["result"]) for r in rounds],
                         [("TLS", "Success"), ("PEAP", "Failure"), ("FAST", "Success")])

    def test_id_mismatch(self):
        self.assertFalse(report(eap(1), eap(2), eap(3, ident=8))["eap_rounds"])

    def test_client_isolation(self):
        self.assertFalse(report(eap(1), eap(2, client=3), eap(3))["eap_rounds"])

    def test_method_mismatch(self):
        self.assertFalse(report(eap(1), eap(2, 25), eap(3))["eap_rounds"])

    def test_identity_redaction(self):
        result = report(eap(2, 1, content=b"private-user"))
        self.assertIn("EAP_Identity", result["feature_evidence"])
        self.assertNotIn("private-user", json.dumps(result))

    def test_truncated(self):
        self.assertEqual(report(eap(1)[:-1])["truncated_frames"], 1)

    def test_protected(self):
        data = bytearray(eap(1))
        data[14] |= 64
        self.assertFalse(report(data)["feature_evidence"])

    def test_fixture_replay(self):
        folder = Path(__file__).resolve().parents[1] / "examples"
        trace = folder / "synthetic/enterprise.pcap"
        self.assertEqual(trace.read_bytes(), make_pcap(list(frames())))
        self.assertEqual(analyze_capture(trace), json.loads((folder / "enterprise_report.json").read_text()))
