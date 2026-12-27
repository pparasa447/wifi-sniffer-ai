import json,struct,tempfile,unittest
from pathlib import Path
from wifi_sniffer.capture import read_capture,Packet
from wifi_sniffer.decode import decode
from wifi_sniffer.analyze import analyze_packets,analyze_capture,band
from wifi_sniffer.reasoning import select_notes,validate_hypothesis
from wifi_sniffer.mcp_server import summarize_findings
from examples.generate_synthetic import frames,make_pcap,mgmt,radiotap,ie

def block(kind,body,endi="<"):
    body+=b"\x00"*((-len(body))%4);size=len(body)+12
    return struct.pack(endi+"II",kind,size)+body+struct.pack(endi+"I",size)
def pcapng(raw):
    s=block(0x0a0d0d0a,struct.pack("<IHHq",0x1a2b3c4d,1,0,-1))
    opt=struct.pack("<HHB",9,1,9)+b"\0"*3+struct.pack("<HH",0,0)
    s+=block(1,struct.pack("<HHI",127,0,65535)+opt)
    s+=block(6,struct.pack("<IIIII",0,0,1_500_000_000,len(raw),len(raw))+raw)
    return s

class Tests(unittest.TestCase):
    def analyze_bytes(self,data):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"capture";path.write_bytes(data);return analyze_capture(path)
    def test_wifi7_markers(self):
        r=self.analyze_bytes(make_pcap(frames()))
        self.assertEqual(r["packets_read"],4)
        self.assertEqual(r["feature_evidence"]["EHT_capabilities"]["count"],2)
        self.assertEqual(r["feature_evidence"]["multi_link_element"]["count"],2)
        self.assertEqual(r["feature_evidence"]["HE_6GHz_band_capabilities"]["count"],2)
        self.assertEqual(r["band_counts"],{"5_GHz":1,"6_GHz":3})
    def test_security_metadata(self):
        r=self.analyze_bytes(make_pcap(frames()))
        for key in ("RSN_present","SAE_AKM_advertised","PMF_capable","PMF_required"):
            self.assertIn(key,r["feature_evidence"])
    def test_retry_status(self):
        r=self.analyze_bytes(make_pcap(frames()))
        self.assertEqual(r["retry"],{"flagged":1,"eligible_observed":4,"fraction":0.25})
        self.assertEqual([x["status"] for x in r["status_events"]],[0,17])
        self.assertEqual(r["reason_events"][0]["reason"],3)
    def test_signal(self):
        r=self.analyze_bytes(make_pcap(frames()))
        self.assertEqual(r["signal_dbm"],{"samples":4,"min":-72,"median":-51.5,"max":-45})
    def test_privacy(self):
        r=json.dumps(self.analyze_bytes(make_pcap(frames())))
        self.assertNotIn("SYNTHETIC-PRIVATE",r)
        self.assertNotIn("020000000001",r)
        self.assertNotIn("02:00:00:00:00:01",r)
    def test_pcapng(self):
        r=self.analyze_bytes(pcapng(frames()[0]))
        self.assertEqual(r["decoded_frames"],1);self.assertEqual(r["band_counts"],{"6_GHz":1})
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/"x";p.write_bytes(pcapng(frames()[0]))
            self.assertEqual(read_capture(p)[0].time,1.5)
    def test_big_endian(self):
        self.assertEqual(self.analyze_bytes(make_pcap(frames(),endian=">"))["decoded_frames"],4)
    def test_nano(self):
        self.assertEqual(self.analyze_bytes(make_pcap(frames(),nano=True))["capture_span_seconds"],3.0)
    def test_raw_80211(self):
        r=self.analyze_bytes(make_pcap([mgmt(8,b"\0"*12+ie(45,b"\0"))],link=105))
        self.assertIn("HT_capabilities",r["feature_evidence"]);self.assertEqual(r["signal_dbm"]["samples"],0)
    def test_unknown_link(self):
        self.assertEqual(self.analyze_bytes(make_pcap([b"abc"],1))["unsupported_linktype_packets"],1)
    def test_truncated_container(self):
        with self.assertRaises(ValueError):self.analyze_bytes(make_pcap(frames())[:-1])
    def test_malformed_radiotap(self):
        self.assertEqual(self.analyze_bytes(make_pcap([b"\0"*5]))["malformed_frames"],1)
    def test_truncated_ie(self):
        r=self.analyze_bytes(make_pcap([radiotap()+mgmt(8,b"\0"*12+b"\xff\x10\x6c")]))
        self.assertEqual(r["truncated_frames"],1);self.assertEqual(r["feature_evidence"],{})
    def test_protected_management(self):
        r=self.analyze_bytes(make_pcap([radiotap()+mgmt(12,b"\x03\x00",protected=True)]))
        self.assertEqual(r["reason_events"],[])
    def test_empty_capture(self):
        r=self.analyze_bytes(make_pcap([]))
        self.assertEqual(r["packets_read"],0);self.assertIsNone(r["retry"]["fraction"])
    def test_invalid_magic(self):
        with self.assertRaises(ValueError):self.analyze_bytes(b"xxxx"+b"\0"*40)
    def test_band(self):
        self.assertEqual(band(2412),"2.4_GHz");self.assertEqual(band(5180),"5_GHz");self.assertEqual(band(5975),"6_GHz")
    def test_local_retrieval(self):
        r=self.analyze_bytes(make_pcap(frames()))
        self.assertIn("modern_phy_advertisement",[x["key"] for x in select_notes(r)])
    def test_citation_validation(self):
        r=self.analyze_bytes(make_pcap(frames()))
        self.assertTrue(validate_hypothesis("Possible retry [frame 3]",r)["references_valid"])
        self.assertFalse(validate_hypothesis("Invalid [frame 999]",r)["references_valid"])
        self.assertFalse(validate_hypothesis("No refs",r)["references_valid"])
    def test_mcp_summary_not_echoed(self):
        r=self.analyze_bytes(make_pcap(frames()))
        r["findings"].append({"code":"fake","frame_refs":[1],"summary":"private"})
        out=json.dumps(summarize_findings(json.dumps(r)))
        self.assertNotIn("private",out);self.assertNotIn("fake",out)
    def test_mcp_invalid(self):
        with self.assertRaises(ValueError):summarize_findings("{}")
    def test_real_report_integrity(self):
        r=json.loads((Path(__file__).parents[1]/"examples/real_mesh_report.json").read_text())
        self.assertEqual(r["packets_read"],33)
        self.assertEqual(sum(r["frame_types"].values()),33)
        self.assertEqual(r["retry"]["flagged"],1)
        self.assertEqual(r["band_counts"],{"2.4_GHz":33})
if __name__=="__main__":unittest.main()
