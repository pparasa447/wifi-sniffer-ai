"""Only inspect EAP header metadata. Identity and method contents stay private."""
METHODS = {1: "Identity", 13: "TLS", 21: "TTLS", 25: "PEAP", 43: "FAST", 55: "TEAP"}
CODES = {1: "Request", 2: "Response", 3: "Success", 4: "Failure"}
SNAP = bytes.fromhex("aaaa03000000888e")


def inspect_data(frame, raw, fc):
    subtype = (fc >> 4) & 15
    if subtype & 4 or fc & 0x0400 or raw[22] & 15:
        return  # no MSDU or fragmented
    pos = 30 if fc & 0x0300 == 0x0300 else 24
    if subtype & 8:
        if len(raw) < pos + 2 or raw[pos] & 128:
            return  # short QoS header or A-MSDU
        pos += 6 if fc & 0x8000 else 2
    if not raw.startswith(SNAP, pos):
        return
    data = raw[pos + len(SNAP):]
    if len(data) < 4 or int.from_bytes(data[2:4], "big") > len(data) - 4:
        frame.truncated = True
        return
    size = int.from_bytes(data[2:4], "big")
    kind = data[1]
    if kind in (1, 2) and size == 0:
        frame.features.append("EAPOL_Start" if kind == 1 else "EAPOL_Logoff")
    elif kind == 3 and size:
        frame.features.append("EAPOL_Key_header")
    elif kind == 0 and size >= 4:
        code, identifier = data[4:6]
        if int.from_bytes(data[6:8], "big") != size or code not in CODES:
            return
        if (code <= 2 and size < 5) or (code >= 3 and size != 4):
            return
        method = data[8] if code <= 2 else None
        frame.eap = (code, identifier, method)
        frame.features.append("EAP_" + CODES[code])
        if method in METHODS:
            frame.features.append("EAP_" + METHODS[method])


def exchanges(frames):
    """Correlate the final visible round by endpoint pair, direction and ID."""
    pending = {}
    for f in frames:
        if not f.eap and "EAPOL_Start" not in f.features and "EAPOL_Logoff" not in f.features:
            continue
        pair = frozenset((f.transmitter, f.receiver))
        if not f.eap:
            pending.pop(pair, None)
            continue
        code, ident, method = f.eap
        if code == 1:
            pending[pair] = (f, None)
            continue
        req, resp = pending.get(pair, (None, None))
        if not req or req.eap[1] != ident:
            continue
        if code == 2 and f.transmitter == req.receiver and method == req.eap[2]:
            pending[pair] = (req, f)
        elif code in (3, 4) and resp and f.transmitter == req.transmitter:
            del pending[pair]
            yield {"method": METHODS.get(req.eap[2], "other"),
                   "result": CODES[code], "frame_refs": [req.number, resp.number, f.number]}
