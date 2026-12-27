"""Evidence aggregation: no SSIDs, MACs, payloads, keys or absolute timestamps."""
from collections import Counter
from statistics import median
from .capture import read_capture
from .decode import decode
from .enterprise import exchanges

def band(mhz):
    if mhz is None:return "unknown"
    if 2400<=mhz<=2500:return "2.4_GHz"
    if 4900<=mhz<5925:return "5_GHz"
    if 5925<=mhz<=7125:return "6_GHz"
    return "other"

def analyze_packets(packets):
    frames=[];errors=0;unsupported=0
    for pkt in packets:
        try:f=decode(pkt)
        except (ValueError,IndexError):errors+=1;continue
        if f is None:unsupported+=1;continue
        frames.append(f)
    types=Counter(f.type for f in frames); mgmt=Counter(f.subtype for f in frames if f.type=="management")
    rssi=[f.rssi_dbm for f in frames if f.rssi_dbm is not None]
    retry=[f for f in frames if f.type in ("management","data") and not f.truncated]
    retries=[f.number for f in retry if f.retry]
    feat={}
    for f in frames:
        for name in f.features:feat.setdefault(name,[]).append(f.number)
    status=[{"frame":f.number,"subtype":f.subtype,"status":f.status} for f in frames if f.status is not None]
    reasons=[{"frame":f.number,"subtype":f.subtype,"reason":f.reason} for f in frames if f.reason is not None]
    ts=[f.time for f in frames if f.time is not None]
    findings=[]
    def finding(code,summary,refs):
        if refs:findings.append({"code":code,"summary":summary,"frame_refs":refs[:50],"reference_count":len(refs)})
    finding("retry_observed","802.11 Retry flag observed; capture retry fraction is not packet-loss rate.",retries)
    finding("nonzero_status","Nonzero management status observed; investigate context, without inferring a root cause.",[s["frame"] for s in status if s["status"]!=0])
    finding("disconnect_event","Disassociation/deauthentication management frame observed; inspect reason code and surrounding trace.",[r["frame"] for r in reasons])
    finding("reassociation_observed","Reassociation management frames observed; not proof of a completed roam or outage duration.",[f.number for f in frames if f.subtype.startswith("reassociation")])
    finding("modern_phy_advertisement","HE/EHT/Multi-Link element identifiers observed; advertisement is not proof of negotiated capabilities or active MLO.",sorted({i for k,v in feat.items() if k.startswith(("HE_","EHT_","multi_link")) for i in v}))
    rounds = list(exchanges(frames))
    finding("eap_failure", "EAP Failure observed. Correlate the exchange with controller and RADIUS logs.", feat.get("EAP_Failure", []))
    finding("eap_success", "EAP Success observed. Check subsequent key installation and IP connectivity separately.", feat.get("EAP_Success", []))
    return {"schema_version":1,"eap_rounds":rounds[:100],"packets_read":len(packets),"decoded_frames":len(frames),"malformed_frames":errors,"unsupported_linktype_packets":unsupported,
            "truncated_frames":sum(f.truncated for f in frames),"frame_types":dict(sorted(types.items())),"management_subtypes":dict(sorted(mgmt.items())),
            "band_counts":dict(sorted(Counter(band(f.channel_mhz) for f in frames).items())),
            "signal_dbm":{"samples":len(rssi),"min":min(rssi) if rssi else None,"median":median(rssi) if rssi else None,"max":max(rssi) if rssi else None},
            "retry":{"flagged":len(retries),"eligible_observed":len(retry),"fraction":round(len(retries)/len(retry),4) if retry else None},
            "capture_span_seconds":round(max(ts)-min(ts),6) if len(ts)>=2 else None,
            "feature_evidence":{k:{"count":len(v),"frame_refs":v[:50]} for k,v in sorted(feat.items())},
            "status_events":status[:100],"reason_events":reasons[:100],"findings":findings,
            "limitations":["Only observed frames; no payload, SSID, MAC address, key or absolute timestamp output.","IE identifiers indicate observed advertisement only; no 320 MHz, 4096-QAM, puncturing or active MLO claim without PHY/link evidence.","No throughput, packet-loss, causal power attribution or complete roaming latency inference. Multiple interfaces may have unsynchronized timestamps.","Protected management contents and unsupported link types are not decrypted or decoded. Wi-Fi 8/802.11bn is research roadmap only."]}

def analyze_capture(path):
    return analyze_packets(read_capture(path))
