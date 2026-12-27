"""Generate synthetic, metadata-only PCAP fixtures. No packets came from RF capture."""
import struct
from pathlib import Path
HERE=Path(__file__).parent
def radiotap(freq=5975,rssi=-50):
    return struct.pack("<BBHIHHb",0,0,13,(1<<3)|(1<<5),freq,0,rssi)
def mgmt(sub,body=b"",retry=False,protected=False):
    fc=(sub<<4)|(0x0800 if retry else 0)|(0x4000 if protected else 0)
    # Locally administered synthetic identifiers; never appear in JSON output.
    return struct.pack("<HH",fc,0)+bytes.fromhex("020000000001020000000002020000000001")+b"\x00\x00"+body
def ie(i,v):return bytes([i,len(v)])+v
def rsn():
    return ie(48,bytes.fromhex("0100000fac040100000fac040100000fac08c000"))
def frames():
    # Minimal marker IEs are deliberately not complete standards-conformant HE/EHT capabilities.
    wifi7=ie(255,b"\x23\x00")+ie(255,b"\x24\x00")+ie(255,b"\x3b\x00")+ie(255,b"\x6c\x00")+ie(255,b"\x6a\x00")+ie(255,b"\x6b\x00")
    beacon=mgmt(8,b"\x00"*12+ie(0,b"SYNTHETIC-PRIVATE")+wifi7+rsn())
    assoc=mgmt(1,struct.pack("<HHH",0,0,1)+wifi7)
    failure=mgmt(3,struct.pack("<HHH",0,17,0),retry=True)
    disconnect=mgmt(12,struct.pack("<H",3))
    return [radiotap(5975,-45)+beacon,radiotap(5975,-47)+assoc,
            radiotap(5975,-56)+failure,radiotap(5180,-72)+disconnect]
def make_pcap(raws,link=127, endian="<", nano=False):
    magic=0xa1b23c4d if nano else 0xa1b2c3d4
    d=struct.pack(endian+"IHHiIII",magic,2,4,0,0,65535,link)
    for i,r in enumerate(raws):
        d+=struct.pack(endian+"IIII",100+i,0,len(r),len(r))+r
    return d
if __name__=="__main__":
    dest=HERE/"synthetic"/"wifi7_markers.pcap";dest.parent.mkdir(exist_ok=True)
    dest.write_bytes(make_pcap(frames()));print(dest)
