"""Bounded PCAP/PCAPNG reader. Never executes commands or exports packet data."""
from dataclasses import dataclass
from pathlib import Path
import struct

MAX_FILE = 64 * 1024 * 1024
MAX_PACKET = 1024 * 1024
MAX_PACKETS = 100_000

@dataclass(frozen=True)
class Packet:
    number: int
    time: float | None
    linktype: int
    data: bytes

def read_capture(path):
    p = Path(path)
    if p.stat().st_size > MAX_FILE:
        raise ValueError("capture exceeds 64 MiB")
    data = p.read_bytes()
    if len(data) < 4: raise ValueError("empty or truncated capture")
    if data[:4] == b"\x0a\x0d\x0d\x0a":
        return _ng(data)
    return _pcap(data)

def _pcap(data):
    magics = {b"\xd4\xc3\xb2\xa1":("<",1e6), b"\xa1\xb2\xc3\xd4":(">",1e6),
              b"\x4d\x3c\xb2\xa1":("<",1e9), b"\xa1\xb2\x3c\x4d":(">",1e9)}
    if data[:4] not in magics: raise ValueError("not PCAP or PCAPNG")
    if len(data)<24: raise ValueError("truncated PCAP header")
    e,scale=magics[data[:4]]
    link=struct.unpack_from(e+"I",data,20)[0]&0xffff
    pos=24; out=[]
    while pos<len(data):
        if len(out)>=MAX_PACKETS: raise ValueError("packet count exceeds limit")
        if pos+16>len(data): raise ValueError("truncated packet header")
        sec,frac,cap,orig=struct.unpack_from(e+"IIII",data,pos); pos+=16
        if cap>MAX_PACKET or cap>orig or pos+cap>len(data) or frac>=scale: raise ValueError("invalid packet length or time")
        out.append(Packet(len(out)+1,sec+frac/scale,link,data[pos:pos+cap])); pos+=cap
    return out

def _options(data,e):
    pos=0
    while pos+4<=len(data):
        code,n=struct.unpack_from(e+"HH",data,pos);pos+=4
        if code==0: return
        if pos+n>len(data): raise ValueError("truncated PCAPNG option")
        yield code,data[pos:pos+n]
        pos+=(n+3)&~3

def _ng(data):
    pos=0; e=None; ifaces=[]; out=[]
    while pos<len(data):
        if pos+12>len(data): raise ValueError("truncated PCAPNG block")
        if data[pos:pos+4]==b"\x0a\x0d\x0d\x0a":
            marker=data[pos+8:pos+12]
            e={b"\x4d\x3c\x2b\x1a":"<",b"\x1a\x2b\x3c\x4d":">"}.get(marker)
            if e is None: raise ValueError("invalid PCAPNG byte order")
            ifaces=[]
        if e is None: raise ValueError("missing PCAPNG section")
        kind,size=struct.unpack_from(e+"II",data,pos)
        if size<12 or size%4 or pos+size>len(data) or struct.unpack_from(e+"I",data,pos+size-4)[0]!=size:
            raise ValueError("invalid PCAPNG block length")
        body=data[pos+8:pos+size-4]; pos+=size
        if kind==1:
            if len(body)<8: raise ValueError("truncated interface description")
            link,_,snap=struct.unpack_from(e+"HHI",body)
            scale=1e6;offset=0
            for code,val in _options(body[8:],e):
                if code==9 and len(val)==1:
                    k=val[0];scale=(2 if k&128 else 10)**(k&127)
                if code==14 and len(val)==8: offset=struct.unpack(e+"q",val)[0]
            ifaces.append((link,scale,offset,snap))
        elif kind==6:
            if len(body)<20: raise ValueError("truncated enhanced packet")
            idx,hi,lo,cap,orig=struct.unpack_from(e+"IIIII",body)
            if idx>=len(ifaces) or cap>MAX_PACKET or cap>orig or 20+((cap+3)&~3)>len(body): raise ValueError("invalid enhanced packet")
            link,scale,offset,_=ifaces[idx]
            out.append(Packet(len(out)+1,((hi<<32)|lo)/scale+offset,link,body[20:20+cap]))
        elif kind==3:
            if len(body)<4 or not ifaces: raise ValueError("invalid simple packet")
            orig=struct.unpack_from(e+"I",body)[0];link,_,_,snap=ifaces[0]
            cap=min(orig,snap or orig)
            if cap>MAX_PACKET or 4+((cap+3)&~3)>len(body): raise ValueError("truncated simple packet")
            out.append(Packet(len(out)+1,None,link,body[4:4+cap]))
        elif kind==2:
            # Obsolete Packet Block still appears in older captures.
            if len(body)<20: raise ValueError("truncated packet block")
            idx,_,hi,lo,cap,orig=struct.unpack_from(e+"HHIIII",body)
            if idx>=len(ifaces) or cap>MAX_PACKET or cap>orig or 20+((cap+3)&~3)>len(body): raise ValueError("invalid packet block")
            link,scale,offset,_=ifaces[idx];out.append(Packet(len(out)+1,((hi<<32)|lo)/scale+offset,link,body[20:20+cap]))
        if len(out)>MAX_PACKETS: raise ValueError("packet count exceeds limit")
    return out
