"""Conservative radiotap and 802.11 management/header metadata decoding."""
from dataclasses import dataclass, field
import struct
from .enterprise import inspect_data

MGMT={0:"association_request",1:"association_response",2:"reassociation_request",3:"reassociation_response",4:"probe_request",5:"probe_response",8:"beacon",9:"atim",10:"disassociation",11:"authentication",12:"deauthentication",13:"action",14:"action_no_ack"}
IE={45:"HT_capabilities",61:"HT_operation",191:"VHT_capabilities",192:"VHT_operation"}
EXT={35:"HE_capabilities",36:"HE_operation",59:"HE_6GHz_band_capabilities",106:"EHT_operation",107:"multi_link_element",108:"EHT_capabilities"}
@dataclass
class Frame:
    number:int
    time:float|None
    type:str
    subtype:str
    retry:bool=False
    channel_mhz:int|None=None
    rssi_dbm:int|None=None
    rate_mbps:float|None=None
    status:int|None=None
    reason:int|None=None
    auth_algorithm:int|None=None
    auth_sequence:int|None=None
    features:list[str]=field(default_factory=list)
    truncated:bool=False
    protected:bool=False
    pm:bool=False
    more_data:bool=False
    # Internal only; never returned by the report.
    transmitter:bytes|None=None
    receiver:bytes|None=None
    eap:tuple|None=None
    bssid:bytes|None=None

def _radiotap(raw):
    if len(raw)<8 or raw[0]!=0: raise ValueError("bad radiotap header")
    length=struct.unpack_from("<H",raw,2)[0]
    if length<8 or length>len(raw): raise ValueError("invalid radiotap length")
    pos=4; words=[]
    while True:
        if pos+4>length or len(words)>=16: raise ValueError("bad radiotap bitmap")
        w=struct.unpack_from("<I",raw,pos)[0];pos+=4;words.append(w)
        if not w&0x80000000:break
    # Only decode stable early fields. Later variable/vendor fields are skipped.
    formats={0:(8,8),1:(1,1),2:(1,1),3:(2,4),4:(2,2),5:(1,1)}
    channel=rssi=rate=flags=None
    for bit,(alignment,size) in formats.items():
        if not words[0]&(1<<bit):continue
        pos=(pos+alignment-1)&~(alignment-1)
        if pos+size>length: raise ValueError("truncated radiotap field")
        if bit==1:flags=raw[pos]
        elif bit==2:rate=raw[pos]/2
        elif bit==3:channel=struct.unpack_from("<H",raw,pos)[0]
        elif bit==5:rssi=struct.unpack_from("b",raw,pos)[0]
        pos+=size
    frame=raw[length:]
    if flags is not None and flags&0x10:
        if len(frame)<4: raise ValueError("truncated FCS")
        frame=frame[:-4]
    return frame,channel,rssi,rate

def _rsn_features(v):
    # RSN IE: version, group suite, pairwise count/suites, AKM count/suites, optional caps.
    features=["RSN_present"]; pos=0
    if len(v)<8 or int.from_bytes(v[:2],"little")!=1:return features
    pos=6
    for field in ("pairwise","akm"):
        if pos+2>len(v):return features
        n=int.from_bytes(v[pos:pos+2],"little");pos+=2
        if n>(len(v)-pos)//4:return features
        if not n:
            return ["RSN_present"]
        for j in range(n):
            suite = v[pos+j*4:pos+j*4+4]
            if suite[:3] != bytes.fromhex("000fac"):
                continue
            selector = suite[3]
            if field == "pairwise":
                cipher = {2:"TKIP", 4:"CCMP_128", 8:"GCMP_128", 9:"GCMP_256", 10:"CCMP_256"}.get(selector)
                if cipher:
                    features.append("RSN_pairwise_" + cipher)
                continue
            if selector in (1, 3, 5):
                features.append("RSN_8021X_AKM")
            if selector in (2, 4, 6):
                features.append("RSN_PSK_AKM")
            if selector in (3, 4, 9):
                features.append("FT_AKM_advertised")
            if selector in (8, 9):
                features.append("SAE_AKM_advertised")
            if selector == 18:
                features.append("OWE_AKM_advertised")
        pos+=n*4
    if "RSN_pairwise_CCMP_128" in features:
        if "RSN_PSK_AKM" in features:
            features.append("WPA2_Personal_compatible")
        if "RSN_8021X_AKM" in features:
            features.append("WPA2_Enterprise_compatible")
    if pos+2<=len(v):
        caps=int.from_bytes(v[pos:pos+2],"little")
        if caps&0x80:features.append("PMF_capable")
        if caps&0x40:features.append("PMF_required")
    return features

def decode(packet):
    raw=packet.data;channel=rssi=rate=None
    if packet.linktype==127:
        raw,channel,rssi,rate=_radiotap(raw)
    elif packet.linktype!=105: return None
    if len(raw)<2: raise ValueError("short 802.11 frame")
    fc=int.from_bytes(raw[:2],"little")
    if fc&3: raise ValueError("unsupported 802.11 protocol version")
    typ=(fc>>2)&3; sub=(fc>>4)&15
    f=Frame(packet.number,packet.time,("management","control","data","extension")[typ],MGMT.get(sub,f"subtype_{sub}") if typ==0 else f"subtype_{sub}",
            retry=bool(fc&0x0800),channel_mhz=channel,rssi_dbm=rssi,rate_mbps=rate,protected=bool(fc&0x4000),pm=bool(fc&0x1000),more_data=bool(fc&0x2000))
    if typ not in (0,2):return f
    if len(raw)<24:f.truncated=True;return f
    f.receiver=raw[4:10];f.transmitter=raw[10:16]
    if typ==0:f.bssid=raw[16:22]
    if f.protected:return f
    if typ == 2:
        inspect_data(f, raw, fc)
        return f
    # Fixed management parameters before information elements. Protected frames are not parsed.
    fixed={0:4,1:6,2:10,3:6,4:0,5:12,8:12,10:2,11:6,12:2}
    if sub not in fixed:return f
    # Management Order bit indicates HT control when present.
    header=28 if fc&0x8000 else 24
    body=raw[header:]
    if len(body)<fixed[sub]:f.truncated=True;return f
    if sub in (1,3):f.status=int.from_bytes(body[2:4],"little")
    elif sub in (10,12):f.reason=int.from_bytes(body[:2],"little");return f
    elif sub==11:
        f.auth_algorithm,f.auth_sequence,f.status=struct.unpack_from("<HHH",body)
        if f.auth_algorithm==3:f.features.append("SAE_authentication_observed")
        return f # Authentication data may contain sensitive material; don't parse it.
    pos=fixed[sub]
    while pos<len(body):
        if pos+2>len(body):f.truncated=True;break
        eid,n=body[pos:pos+2];pos+=2
        if pos+n>len(body):f.truncated=True;break
        v=body[pos:pos+n];pos+=n
        if eid in (1, 50):
            rates = {r & 127 for r in v}
            if channel and 2400 <= channel <= 2500:
                if rates & {2, 4, 11, 22}:
                    f.features.append("802.11b_compatible_rates")
                if rates & {12, 18, 24, 36, 48, 72, 96, 108}:
                    f.features.append("802.11g_compatible_rates")
            if channel and 4900 <= channel < 5925 and rates & {12, 18, 24, 36, 48, 72, 96, 108}:
                f.features.append("802.11a_compatible_rates")
        elif eid == 42 and n == 1:
            f.features.append("ERP_information")
        elif eid == 54 and n == 3:
            f.features.append("FT_mobility_domain")
        elif eid in IE and n:f.features.append(IE[eid])
        elif eid==255 and n>=2 and v[0] in EXT:f.features.append(EXT[v[0]])
        elif eid==48:
            security = _rsn_features(v)
            if sub not in (5, 8):
                security = [x for x in security if not x.startswith("WPA2_")]
            f.features.extend(security)
    f.features=sorted(set(f.features))
    return f
