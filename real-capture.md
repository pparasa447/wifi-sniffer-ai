# Real sample capture analysis and provenance

The sample used in local verification is `mesh_assoc_truncated.pcapng`, described by the [Wireshark SampleCaptures](https://wiki.wireshark.org/SampleCaptures) collection as an 802.11s association/beacon capture. A public mirror hosts the exact file at:

https://github.com/stanleygeorgein/SampleNetworkCaptures/blob/main/specific-protocols-and-protocol-families/wifi-wireless-lan-captures-80211/mesh_assoc_truncated.pcapng

Accessed for analysis on 2026-12-27. Git blob SHA: `a4638e9eeafcf409fdb6f9b8295d12c780bcc511`. File SHA-256: `c7bbabf3e51956d7f0c65eb1252a2b9e577bde3b3df1394320833c6e7fa2f5f0`. Size: 6,388 bytes. The original capture is **not** redistributed; use the upstream file link. Only derived metadata counts, signal samples' summary statistics and frame references are committed. No originating identities, payloads or absolute timestamps are included.

## Reproduce

1. Download the publicly listed sample to a local ignored `captures/` directory (or supply an authorized capture of your choice).
2. Check its SHA-256 against the value above.
3. Run:

```bash
python -m wifi_sniffer captures/mesh_assoc_truncated.pcapng --output report.json
```

The resulting report should match `examples/real_mesh_report.json` for the exact file. 33 frames: 24 management, 6 control, 3 data. 19 beacon frames each include HT capabilities/operation markers. The decoder observes action frames but does not parse action body semantics, so it does not claim completed mesh peering. Frame 16 exhibits the Retry flag; 1/27 eligible captured frames, 3.7%. Median RSSI is -43 dBm (-66 to -40 dBm); all 33 have 2.4 GHz frequency metadata. Capture span 1.228736 seconds. None of these observations proves an engineering defect or a link's throughput.

## Capture your own lab sample

On a dedicated Wi-Fi test setup you own or are explicitly authorized to monitor, use Wireshark's capture UI with a compatible, already-configured monitor-mode adapter and the lab's selected channel. Limit the duration and scope, exclude unrelated devices, and save PCAPNG locally. Monitor-mode support and available 6 GHz/multi-link coverage depend on adapter, OS, driver, region and permissions. This project does not configure the adapter or start a radio capture. Do not capture unrelated people's traffic, credentials or private payloads. Analyze locally and share only the reviewed aggregate report.

## Synthetic vs real

The Wi-Fi 7 marker fixture is a tiny **synthetic** PCAP generated from minimal marker information elements, not a real or standards-conformant RF exchange. The actual public sample is older; use an authorized Wi-Fi 7 capture to validate field interpretation and per-link evidence. No claim of tested Wi-Fi 7 hardware operation.
