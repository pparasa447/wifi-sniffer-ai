"""Compare the synthetic enterprise replay against the reviewed report."""
import json
from pathlib import Path
from wifi_sniffer.analyze import analyze_capture

result = analyze_capture("examples/synthetic/enterprise.pcap")
expected = json.loads(Path("examples/enterprise_report.json").read_text())
print(json.dumps({"frames":result["packets_read"], "rounds":result["eap_rounds"]}))
if result != expected:
    raise SystemExit("Enterprise replay diverged from the expected report")
