"""Synthetic frame headers only. No certificates, key material or credentials."""
from pathlib import Path
from struct import pack
from .generate_synthetic import mgmt, ie, radiotap, make_pcap


def beacon(freq, rates, extra=b"", akm=1, cipher=4):
    oui = bytes.fromhex("000fac")
    suite = oui + bytes([cipher])
    rsn = pack("<H", 1) + suite + pack("<H", 1) + suite
    rsn += pack("<H", 1) + oui + bytes([akm]) + bytes(2)
    return radiotap(freq) + mgmt(8, bytes(12) + ie(1, bytes(rates)) + extra + ie(48, rsn))


def eap(code, method=13, ident=7, client=2, qos=False, content=b""):
    ap = bytes.fromhex("020000000001")
    sta = bytes([2, 0, 0, 0, 0, client])
    addresses = (ap + sta if code == 2 else sta + ap) + ap
    fc = (0x88 if qos else 8) | (0x100 if code == 2 else 0x200)
    header = pack("<HH", fc, 0) + addresses + bytes(2) + bytes(2 if qos else 0)
    body = bytes([method]) + content if code <= 2 else b""
    packet = pack("!BBH", code, ident, len(body)+4) + body
    return radiotap(5180) + header + bytes.fromhex("aaaa03000000888e0200") + pack("!H", len(packet)) + packet


def frames():
    yield beacon(2412, [130, 132, 139, 150], ie(50, bytes([12, 24, 48])) + ie(42, bytes(1)) + ie(45, bytes(26)), 2)
    yield beacon(5180, [140, 152, 176], ie(45, bytes(26)) + ie(191, bytes(12)) + ie(54, bytes(3)), 3)
    for client, method, result in [(2, 13, 3), (3, 25, 4), (4, 43, 3)]:
        for code in (1, 2, result):
            yield eap(code, method, client=client, qos=True)


if __name__ == "__main__":
    Path("examples/synthetic/enterprise.pcap").write_bytes(make_pcap(list(frames())))
