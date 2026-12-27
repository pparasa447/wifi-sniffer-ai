# wifi-sniffer-ai
AI-powered Wi-Fi packet capture analysis and automation framework supporting Wi-Fi 6/6E/7, WPA3, roaming, and performance diagnostics using Python, LangGraph, local LLMs, and MCP, with automated regression tests and real-world PCAP analysis.


Reproduce a wireless validation finding from a packet trace. The offline Python analyzer produces JSON with frame numbers for cross-checking in Wireshark. Python 3.11+ is sufficient for the core workflow.

## Quick start

```sh
python3 -m wifi_sniffer examples/synthetic/wifi7_markers.pcap
python3 -m unittest discover -s tests -v
```

For an authorized lab recording, substitute your PCAP or PCAPNG path. Supported link types are raw 802.11 and Radiotap. Limits are 64 MiB, 100,000 packets and 1 MiB per packet. Check malformed, truncated and unsupported counters before drawing conclusions.

## Case study • Why did the retry counter rise?

[Get the original capture and reproduce the report](real-capture.md) · [Expected report](examples/real_mesh_report.json)

The original Dumpcap monitor-mode trace covers 1.228736 seconds at 2417 MHz. Of 33 frames, 19 are beacons, five are management actions, six are control and three are data. Median signal across all frames is −43 dBm. No HE or EHT evidence appears in this sample.

In Wireshark use `frame.number == 15 || frame.number == 16`. Both frames have sequence number 1, fragment 0. The second arrived 1.608 ms later with Retry set. Signal changed from −43 to −45 dBm. In the original trace the addresses and action contents also matched. Frame 17 is an ACK, but this analyzer does not correlate ACK addresses. A missing ACK at the monitor cannot establish what the sender heard.

One flagged management frame divided by 27 observed management and data frames gives 3.70%. All three data frames have Retry clear. Treat this as one management retry in a short interval. To diagnose a throughput complaint, collect a longer trace during load and compare data retries with AP counters.

To run both additional replay tests, place the exact linked capture at `captures/mesh_assoc_truncated.pcapng` and rerun the test command. The raw recording stays outside Git.

## Modern WLAN validation

[Generated example](examples/generate_synthetic.py) · [Expected report](examples/synthetic_report.json)

| Check | What to inspect |
|---|---|
| Wi-Fi 6 / 6E | HE capability and operation IDs, 6 GHz capability and independent Radiotap frequency evidence |
| Wi-Fi 7 | EHT capability, EHT operation and Multi-Link element IDs |
| Security | SAE AKM advertisement and PMF capable/required bits |
| Roaming | Reassociation status 17 on frame 3 and deauthentication reason 3 on frame 4 |

The synthetic fixture exercises marker recognition using abbreviated elements. These markers cannot prove negotiated 320 MHz, 4096-QAM or active MLO. For an MLO lab test, correlate an association exchange with synchronized captures of traffic on each negotiated link. Wi-Fi 8 / [IEEE 802.11bn](https://www.ieee802.org/11/Reports/tgbn_update.htm) remains draft research scope. No UHR decoder is included.

## Optional local AI

Install with `python3 -m pip install -e '.[ai]'`. With Ollama serving qwen2.5:3b on localhost, append `--ai` to the analyzer command. LangGraph selects diagnostic notes, requests a hypothesis using summary metadata and checks cited frame numbers against findings. Check the interpretation manually. A valid reference alone cannot establish causality. The optional MCP module exposes summary lookup. Core tests run offline without model weights.
