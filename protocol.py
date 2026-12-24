"""Wire layer: crypto, protobuf, login chain, TCP framing, UDP framing."""

import asyncio, socket, struct, random, time, os, threading
from urllib.parse import urlsplit
from datetime import datetime

import requests, urllib3
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

from constants import (
    AES_KEY, AES_IV, CLIENT_SECRET, APP_ID, OAUTH_URL, MAJOR_LOGIN_URL,
    GETLOGIN_HOST, CLIENT_VERSION, RELEASE_VERSION, REGION,
    DEFAULT_MASK, UDP_DEVICE_ID, UDP_CLIENT_IP, UDP_DEVICE_HASH,
    FIELD_SIZES, FIELD_NAMES, PING_MSG_KEYS,
    MATCH_START_HEX_STANDARD, MATCH_START_HEX_CRAFTLAND,
)

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# TLS certificate verification is ON by default. XNF_TLS_VERIFY=0 is only an
# operator escape hatch for networks with a broken interception certificate.
TLS_VERIFY = (os.environ.get("XNF_TLS_VERIFY", "1").strip().lower()
              not in ("0", "false", "no", "off"))


# ═══════════════════════════════════════════════════════════════════════
#  Logging (colour coded)
# ═══════════════════════════════════════════════════════════════════════
_COLOR = os.environ.get("NO_COLOR", "") == ""
_G  = "\033[92m" if _COLOR else ""     # green  → normal / info / ok
_R  = "\033[91m" if _COLOR else ""     # red    → errors (login fail etc.)
_Y  = "\033[93m" if _COLOR else ""     # yellow → match start
_B  = "\033[1m"  if _COLOR else ""     # bold
_X  = "\033[0m"  if _COLOR else ""     # reset

def _ts(): return time.strftime("%H:%M:%S")
def hdr(t):  print(f"\n{_B}{_G}{'='*70}\n  {t}\n{'='*70}{_X}", flush=True)
def ok(m):   print(f"{_G}[{_ts()}] [+] {m}{_X}", flush=True)
def info(m): print(f"{_G}[{_ts()}] [i] {m}{_X}", flush=True)
def warn(m): print(f"{_Y}[{_ts()}] [!] {m}{_X}", flush=True)
def err(m):  print(f"{_R}[{_ts()}] [-] {m}{_X}", flush=True)
def match(m):print(f"{_B}{_Y}[{_ts()}] [M] {m}{_X}", flush=True)   # ← yellow match-start


# ═══════════════════════════════════════════════════════════════════════
#  DNS-over-HTTPS fallback
#  • If the ISP blocks/poisons DNS for garena/freefire hosts, we query
#    Cloudflare (1.1.1.1) or Google (8.8.8.8) DoH endpoints — both by IP,
#    so no bootstrap DNS needed.
#  • Patches socket.getaddrinfo ONCE. Works transparently for asyncio
#    TCP connects AND requests/urllib3 HTTP calls.
# ═══════════════════════════════════════════════════════════════════════
_DOH_CACHE: dict = {}
_DOH_ENDPOINTS = (
    "https://1.1.1.1/dns-query",     # Cloudflare primary (IP)
    "https://1.0.0.1/dns-query",     # Cloudflare secondary (IP)
    "https://8.8.8.8/resolve",       # Google fallback (IP)
)
_DOH_TIMEOUT = 6

# ── Thread-local keep-alive HTTP session ────────────────────────────────
_TLS = threading.local()


def _http() -> requests.Session:
    """One pooled Session per thread (64 keep-alive connections)."""
    sess = getattr(_TLS, "session", None)
    if sess is None:
        sess = requests.Session()
        adapter = requests.adapters.HTTPAdapter(
            pool_connections=64, pool_maxsize=64)
        sess.mount("https://", adapter)
        sess.mount("http://", adapter)
        sess.headers["Connection"] = "keep-alive"
        _TLS.session = sess
    return sess


def _request(method: str, url: str, **kwargs):
    """HTTP request with one retry on transient network errors."""
    last = None
    for attempt in range(2):
        try:
            return _http().request(method, url, **kwargs)
        except (requests.ConnectionError, requests.Timeout) as exc:
            last = exc
            if attempt == 0:
                time.sleep(0.4)
    raise last


def _doh_resolve_sync(host: str):
    if host in _DOH_CACHE:
        return _DOH_CACHE[host]
    for url in _DOH_ENDPOINTS:
        try:
            r = _request(
                "GET",
                url,
                params={"name": host, "type": "A"},
                headers={"accept": "application/dns-json"},
                timeout=_DOH_TIMEOUT,
                verify=TLS_VERIFY,
            )
            if r.status_code != 200:
                continue
            for ans in (r.json().get("Answer") or []):
                if ans.get("type") == 1 and ans.get("data"):
                    ip = ans["data"]
                    _DOH_CACHE[host] = ip
                    info(f"DoH resolved {host} → {ip}")
                    return ip
        except Exception:
            continue
    return None

_orig_getaddrinfo = socket.getaddrinfo
def _patched_getaddrinfo(host, port, *args, **kwargs):
    try:
        return _orig_getaddrinfo(host, port, *args, **kwargs)
    except socket.gaierror:
        if isinstance(host, str) and not host.replace(".", "").isdigit():
            ip = _doh_resolve_sync(host)
            if ip:
                return _orig_getaddrinfo(ip, port, *args, **kwargs)
        raise
socket.getaddrinfo = _patched_getaddrinfo


# ═══════════════════════════════════════════════════════════════════════
#  MATCH-START builder (BR + Craftland, dynamic map code)
# ═══════════════════════════════════════════════════════════════════════
CRAFTLAND_DEFAULT_ID = "068B6C8B700BE9C165760D65AED88604Q465"
STANDARD_DEFAULT_CODE = "Q07D64"


def _parse_map_code(code: str):
    """Return (map_id, is_craftland) or (None, False) for empty."""
    code = (code or "").strip()
    if not code:
        return None, False

    if code.startswith("#"):
        code = code[1:]

    up = code.upper()
    if up.startswith("FREEFIRE"):
        map_id = code[len("FREEFIRE"):]
        if "/" in map_id:
            map_id = map_id.split("/", 1)[0]
        return map_id, True

    if len(code) == 36:
        return code, True

    if len(code) == 6:
        return code, False

    raise ValueError(
        f"unrecognised map code: {code!r} "
        f"(expected 6-char BR, 36-char hex, or #FREEFIRE…)"
    )

parse_map_code = _parse_map_code


def build_match_start(map_code: str = "") -> bytes:
    """Build the MATCH-START plaintext for the given map code."""
    map_id, is_craftland = _parse_map_code(map_code)

    if map_id is None:
        return bytes.fromhex(MATCH_START_HEX_STANDARD)

    if is_craftland:
        if len(map_id) != 36:
            raise ValueError(
                f"Craftland map ID must be 36 chars, got {len(map_id)}: {map_id!r}"
            )
        template = MATCH_START_HEX_CRAFTLAND
        old_short_hex = CRAFTLAND_DEFAULT_ID.encode().hex()
        new_short_hex = map_id.encode().hex()
        template = template.replace(old_short_hex, new_short_hex)
        old_full_hex = f"#FREEFIRE{CRAFTLAND_DEFAULT_ID}/1".encode().hex()
        new_full_hex = f"#FREEFIRE{map_id}/1".encode().hex()
        template = template.replace(old_full_hex, new_full_hex)
        return bytes.fromhex(template)

    if len(map_id) != 6:
        raise ValueError(
            f"BR map code must be 6 chars, got {len(map_id)}: {map_id!r}"
        )
    template = MATCH_START_HEX_STANDARD
    template = template.replace(
        STANDARD_DEFAULT_CODE.encode().hex(),
        map_id.encode().hex(),
    )
    return bytes.fromhex(template)


# ═══════════════════════════════════════════════════════════════════════
#  AES
# ═══════════════════════════════════════════════════════════════════════
def aes_enc(data, key=AES_KEY, iv=AES_IV):
    return AES.new(key, AES.MODE_CBC, iv).encrypt(pad(data, AES.block_size))

def aes_dec(data, key=AES_KEY, iv=AES_IV):
    if not data or len(data) % 16: return None
    try:
        try: return unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(data), 16)
        except ValueError: return AES.new(key, AES.MODE_CBC, iv).decrypt(data)
    except Exception:
        return None


# ═══════════════════════════════════════════════════════════════════════
#  CRC7
# ═══════════════════════════════════════════════════════════════════════
_CRC7_TABLE = bytes([
    0,9,18,27,36,45,54,63,72,65,90,83,108,101,126,119,25,16,11,2,61,52,47,38,
    81,88,67,74,117,124,103,110,50,59,32,41,22,31,4,13,122,115,104,97,94,87,
    76,69,43,34,57,48,15,6,29,20,99,106,113,120,71,78,85,92,100,109,118,127,
    64,73,82,91,44,37,62,55,8,1,26,19,125,116,111,102,89,80,75,66,53,60,39,
    46,17,24,3,10,86,95,68,77,114,123,96,105,30,23,12,5,58,51,40,33,79,70,
    93,84,107,98,121,112,7,14,21,28,35,42,49,56,65,72,83,90,101,108,119,126,
    9,0,27,18,45,36,63,54,88,81,74,67,124,117,110,103,16,25,2,11,52,61,38,
    47,115,122,97,104,87,94,69,76,59,50,41,32,31,22,13,4,106,99,120,113,78,
    71,92,85,34,43,48,57,6,15,20,29,37,44,55,62,1,8,19,26,109,100,127,118,
    73,64,91,82,60,53,46,39,24,17,10,3,116,125,102,111,80,89,66,75,23,30,5,
    12,51,58,33,40,95,86,77,68,123,114,105,96,14,7,28,21,42,35,56,49,70,79,
    84,93,98,107,112,121,
])

def crc7(buf, c=0):
    c &= 0x7F
    for b in buf:
        c = _CRC7_TABLE[((2 * c) ^ b) & 0xFF] & 0x7F
    return c


# ═══════════════════════════════════════════════════════════════════════
#  TEA
# ═══════════════════════════════════════════════════════════════════════
_M, _DELTA, _ROUNDS = 0xFFFFFFFF, 0x9E3779B9, 16

def _tea_enc(v0, v1, k):
    s = 0
    for _ in range(_ROUNDS):
        s = (s + _DELTA) & _M
        v0 = (v0 + ((((v1 << 4) + k[0]) & _M) ^ ((v1 + s) & _M) ^ ((v1 >> 5) + k[1]))) & _M
        v1 = (v1 + ((((v0 << 4) + k[2]) & _M) ^ ((v0 + s) & _M) ^ ((v0 >> 5) + k[3]))) & _M
    return v0, v1

def _tea_dec(v0, v1, k):
    s = (_DELTA * _ROUNDS) & _M
    for _ in range(_ROUNDS):
        v1 = (v1 - ((((v0 << 4) + k[2]) & _M) ^ ((v0 + s) & _M) ^ ((v0 >> 5) + k[3]))) & _M
        v0 = (v0 - ((((v1 << 4) + k[0]) & _M) ^ ((v1 + s) & _M) ^ ((v1 >> 5) + k[1]))) & _M
        s = (s - _DELTA) & _M
    return v0, v1

def _udp_pad(c):
    p = (8 - (len(c) + 10) % 8) % 8
    return bytes([p]) + bytes(p + 2) + c + bytes(7)

def udp_enc(content, key):
    padded = _udp_pad(content)
    k = struct.unpack("<4I", key)
    out = bytearray(len(padded))
    pc = pi = bytes(8)
    for i in range(0, len(padded), 8):
        d = bytes(a ^ b for a, b in zip(padded[i:i+8], pc))
        x = struct.pack("<2I", *_tea_enc(*struct.unpack("<2I", d), k))
        c = bytes(a ^ b for a, b in zip(x, pi))
        out[i:i+8] = c
        pc, pi = c, d
    return bytes(out)

def udp_dec(body, key):
    if not body or len(body) % 8: return b""
    k = struct.unpack("<4I", key)
    out = bytearray(len(body))
    pc = pi = bytes(8)
    for i in range(0, len(body), 8):
        x = bytes(a ^ b for a, b in zip(body[i:i+8], pi))
        d = struct.pack("<2I", *_tea_dec(*struct.unpack("<2I", x), k))
        out[i:i+8] = bytes(a ^ b for a, b in zip(d, pc))
        pc, pi = body[i:i+8], d
    return bytes(out)

def strip_tea_pad(pl):
    if len(pl) < 10: return pl
    p = pl[0]
    start = p + 3
    end = len(pl) - 7
    if start >= end: return b""
    return pl[start:end]


# ═══════════════════════════════════════════════════════════════════════
#  Protobuf
# ═══════════════════════════════════════════════════════════════════════
def _wv(v):
    if v < 0: v &= (1 << 64) - 1
    out = bytearray()
    while True:
        b = v & 0x7F; v >>= 7
        if v: b |= 0x80
        out.append(b)
        if not v: break
    return bytes(out)

def _fv(n, v): return _wv((n << 3) | 0) + _wv(int(v))
def _fs(n, s):
    b = s.encode() if isinstance(s, str) else bytes(s)
    return _wv((n << 3) | 2) + _wv(len(b)) + b
def _fb(n, b): return _wv((n << 3) | 2) + _wv(len(b)) + bytes(b)

def _serialize(d):
    out = bytearray()
    for k, v in d.items():
        if   isinstance(v, bool):               out += _fv(k, 1 if v else 0)
        elif isinstance(v, int):                out += _fv(k, v)
        elif isinstance(v, str):                out += _fs(k, v)
        elif isinstance(v, (bytes, bytearray)): out += _fb(k, v)
    return bytes(out)

def _rv(buf, off):
    r, s = 0, 0
    while True:
        b = buf[off]; off += 1
        r |= (b & 0x7F) << s
        if not (b & 0x80): return r, off
        s += 7

def _dec_len(raw, depth):
    if raw and all(32 <= b < 127 or b in (9, 10, 13) for b in raw):
        try: return raw.decode("utf-8")
        except Exception: pass
    if depth < 6 and len(raw) >= 2:
        try:
            sub, used = _parse(raw, depth + 1)
            if used == len(raw) and sub: return sub
        except Exception: pass
    try: return raw.decode("utf-8")
    except Exception: return raw

def _parse(buf, depth=0):
    out, off = {}, 0
    while off < len(buf):
        try: tag, off = _rv(buf, off)
        except Exception: break
        f, w = tag >> 3, tag & 7
        if f == 0: break
        try:
            if   w == 0: v, off = _rv(buf, off)
            elif w == 1: v = buf[off:off+8]; off += 8
            elif w == 2:
                ln, off = _rv(buf, off)
                chunk = buf[off:off+ln]; off += ln
                v = _dec_len(chunk, depth)
            elif w == 5: v = buf[off:off+4]; off += 4
            else: break
        except Exception: break
        if f in out:
            if isinstance(out[f], list): out[f].append(v)
            else: out[f] = [out[f], v]
        else: out[f] = v
    return out, off

def parse_proto(b):
    try: return _parse(b, 0)[0]
    except Exception: return {}

def _first(d, k, dflt=None):
    v = d.get(k, dflt)
    if isinstance(v, list): v = v[0] if v else dflt
    return v

def to_int(v, dflt=0):
    if isinstance(v, int): return v
    if isinstance(v, (bytes, bytearray)):
        try: return int(v.decode("ascii", "ignore"))
        except Exception: return dflt
    try: return int(v)
    except Exception: return dflt

def to_str(v, dflt=""):
    if isinstance(v, (bytes, bytearray)):
        try: return v.decode("utf-8", "ignore")
        except Exception: return dflt
    return v if isinstance(v, str) else str(v)


# ═══════════════════════════════════════════════════════════════════════
#  UDP framing
# ═══════════════════════════════════════════════════════════════════════
def non_reliable(mask):
    return "".join(c for c in mask if c != "2")

def build_pkt(cmd, content, key, mask, *, reliable=True, order_id=0,
              send_option=1, flags=1, msg_key=None, extra=b""):
    k0 = key[0]
    if extra: flags |= 4
    layout = [int(c) for c in (mask if reliable else non_reliable(mask))]
    body = udp_enc(content, key) if flags & 1 else content
    values = {0: send_option, 1: cmd, 2: order_id, 3: flags, 4: len(body)}
    head = b""
    for c in layout:
        v, n = values[c], FIELD_SIZES[c]
        head += (bytes([(v ^ k0) & 0xFF]) if n == 1
                 else struct.pack("<H", (v ^ ((k0 << 8) | k0)) & 0xFFFF))
    rest = head + bytes(b ^ k0 for b in extra) + body
    mk = msg_key if msg_key is not None else 90 + random.randrange(20)
    return bytes([mk, crc7(rest)]) + rest

def decode_header(pkt, key, mask):
    if len(pkt) < 8: return None
    k0 = key[0]
    v80 = ((k0 << 8) | k0) & 0xFFFF
    crc_ok = (pkt[1] & 0x7F) == crc7(pkt[2:])
    for m in (mask, non_reliable(mask)):
        off, f, valid = 2, {}, True
        for ch in m:
            c = int(ch); n = FIELD_SIZES[c]
            if off + n > len(pkt): valid = False; break
            if n == 1: f[FIELD_NAMES[c]] = pkt[off] ^ k0
            else: f[FIELD_NAMES[c]] = ((pkt[off] | (pkt[off+1] << 8)) ^ v80) & 0xFFFF
            off += n
        if not valid: continue
        if f["flags"] > 7 or f["sendOption"] > 7: continue
        extra = 3 if f["flags"] & 4 else 0
        if f["length"] != len(pkt) - off - extra: continue
        return {"mask": m, "header_len": off, "extra": extra,
                "crc_ok": crc_ok, "msg_key": pkt[0], "orderId": None, **f}
    return None


# ═══════════════════════════════════════════════════════════════════════
#  UDP packet builders
# ═══════════════════════════════════════════════════════════════════════
def pkt_hello(player_id, suffix, key, mask):
    data = f"{player_id}_{suffix}".encode()
    data = data.ljust(16, b"\x00")[:16]
    body = b"\x10\x00\x00\x00" + data + b"\x00" * 10
    return build_pkt(1, body, key, mask, reliable=True, order_id=0,
                     send_option=1, flags=1, msg_key=0x5E)

def pkt_ack(acked, key, mask, msg_key=0x68):
    body = struct.pack("<H", acked & 0xFFFF)
    return build_pkt(2, body, key, mask, reliable=False, order_id=0,
                     send_option=0, flags=1, msg_key=msg_key)

def pkt_auth3043(seq, account_id, match_id, key, mask, order_id, msg_key):
    body = bytes([seq & 0xFF]) + _wv(account_id) + _wv(match_id)
    return build_pkt(3043, body, key, mask, reliable=True, order_id=order_id,
                     send_option=2, flags=1, msg_key=msg_key)

def _build_auth448(acc, mid, rc, rn):
    o = bytearray()
    o += _wv(acc) + _wv(mid)
    o += bytes([0x01, 0x35])
    o += _wv(mid)
    o += bytes.fromhex("1900e907000000000102020101")
    o += _wv((len(b"IN") << 1)) + b"IN"
    o += bytes.fromhex("0002030001000004")
    o += _wv((len(CLIENT_VERSION) << 1)) + CLIENT_VERSION.encode()
    o += _wv((len(UDP_DEVICE_ID) << 1)) + UDP_DEVICE_ID.encode()
    o += b"\x00" * 8
    o += _wv((len(rc) << 1)) + rc.encode()
    o += _wv((len(rn) << 1)) + rn.encode()
    o += bytes.fromhex(
        "000000000000000000000100000000000100000000000c00a0c5c7d7ebe598df110200")
    o += _wv((len(UDP_CLIENT_IP) << 1)) + UDP_CLIENT_IP.encode()
    o += _wv((len(UDP_DEVICE_HASH) << 1)) + UDP_DEVICE_HASH.encode()
    o += b"\x00"
    return bytes(o)

def pkt_auth448(acc, mid, rc, rn, key, mask, order_id=2, msg_key=0x60):
    body = _build_auth448(acc, mid, rc, rn)
    return build_pkt(448, body, key, mask, reliable=True, order_id=order_id,
                     send_option=2, flags=1, msg_key=msg_key)


# ── join packets captured from a working client ──────────────────────
# cmd=447 "join match prepare": opaque device/session blob captured verbatim.
_PREPARE447_HEX = (
    "00800138616537666637393466613862336262336430363761633332633463346136613766373839326333383032363364393361383334646563333338373932343131"
    "ea061fd410d25ba53c496267bb0646f6dd5456198044246be6f5770ff636f0c414200e62fad69a426ce0355a8b08c5254116bb51f3545d9eed1e49f3a72ae29"
    "00ab4ea31c871a8ba27b2b88869d236d016aeb77791324b019c7c2d8ff1335db212a2f869698dd5c401ef3636be569c15de77213b2f34fc23b13bf30ca68d2b"
    "c0cc50c1cc03a7e6da46feaab0076c1472d13fd203f972b4361d35d4a887b81e747a135b3d0822e923fbf2638fc425750cf4678babfa93d1dad7297347540d"
    "ce4ef2b9468bbc250883304c6e67af165b9bc25a8f941a38d1fa40bfc85ed8571650ae84cab7b1930d9a29410e6f4162dfe9372d3fee0ab6d727157b6bab830"
    "2d4f8e2f5dd80f670e339a31f2237885731164c49780f83bb94e0c75102c65e66f104a6496f9aa54554647be4a7458a3b3bc1ed7bb4c1fc589f19fbc55a0931"
    "510f4ee14e27fae9ddd549fdb77319757374d8fff77b73f1d15f1404f769fda2a70f16f77107462454334a1ed392b0c0f28d75d85eaf9e0fb700ec854b9f7958"
    "bea20caaef42d928ad19988c4bbe3e3b5a3a8873bb93495c6c0c4766813b96135e95ebea7da2be72a50fabbc1c19015b76eeaae3a1e23929d4a8")

_JOIN448_VERSION_CODE = "2019121492"

def pkt_prepare447(key, mask, order_id=2, msg_key=0x5E):
    return build_pkt(447, bytes.fromhex(_PREPARE447_HEX), key, mask,
                     reliable=True, order_id=order_id, send_option=2,
                     flags=1, msg_key=msg_key)

def pkt_join448(acc, mid, nick, map_code, room_name, server_ip, key, mask,
                order_id=3, msg_key=0x60):
    o = bytearray()
    o += _wv(int(acc)) + _wv(int(mid))
    o += bytes.fromhex("0135") + _wv(int(mid))
    o += bytes.fromhex("2000e90700000100010202010104494e0002030001000004")
    o += _wv(len(CLIENT_VERSION) << 1) + CLIENT_VERSION.encode()
    o += _wv(len(_JOIN448_VERSION_CODE) << 1) + _JOIN448_VERSION_CODE.encode()
    o += bytes.fromhex("0000000000") + _wv(int(acc))
    o += _wv(len(nick) << 1) + nick.encode()
    o += b"\x00" + _wv(len(map_code) << 1) + map_code.encode()
    o += _wv(len(room_name) << 1) + room_name.encode()
    o += bytes.fromhex(
        "0000000000000000000100003a00000100000000010c00bcbcc6faaae3addf110200")
    o += _wv(len(server_ip) << 1) + server_ip.encode()
    o += b"\x00"
    return build_pkt(448, bytes(o), key, mask, reliable=True, order_id=order_id,
                     send_option=2, flags=1, msg_key=msg_key)


# Follow-up join packets captured from a working client (cmd, msg_key,
# decrypted content hex). They contain no account/match ids, so they are
# replayed with the local session key and sequential order ids.
_JOIN_EXTRA = [
    (1364, 0x62, "582b3c83a4ace17d17cda631ed76285d4c1dc93cf1cdde48c1bdeb227dffe0f05e2cab18e35517a16817ad2162caa1ed9688cc7b1c2463037bd5ec8060dfef8d1b5862ed4eb80b545d7484670ffef8defb36bc841352a26aa270d1f7c773ca2d23519c420b249ec16b04aa6c3652703165d270c161394fac078e91712f883d7a076f3a6e4dbb65ac074daee7f39ec969cd2e7664358ffe4f32ed6b55f48f7353f392e08b240d73a6b779aaea4aece8171d3ef07bd59ea378074618fc639804029083490e9d5f6cc348f6dccb452d664ea18f1e26ea4c3edac1e9f6f40b784bc667f3c73a460d45aa620b50ea975fe56aa0dbaf32760c6f1b7de58e55eed0f8c7293a1b0ca4d11fcc9504719c6a158e453ecd95276b46004d11d1e83c6eb223a6f2b7b0f08da4f4d4d9a7500690ec13379a9bad6dcd110859a442ffe948486db8df72cd2addbf1bf28c0441309cc6766c9d7bdc24ab5009fc3f5b011bb1d0552dae0cc7f482669529401e3a73c3abbac3fce82af2ff042d01903510ad541b4b3c2b39e36c0892efd58647221a902d528185668ba418157c4428d8bed01f0eb8323eae2495ed99b7b07cc6de3cbda93390d1168e302a0c6efd398ad85c6b1c580552f95f0b6eb9ac33fa4833e5e2e40aad33e28dafb8d5ba0642b5533cc7c01e741a1108f0ac26ca360f23e7ce6c284579266c27a735e0c069027c1cd40d4aab0e64bbb8111aeedc38c533150b546b4db493f88138042d0dc7804953191043a86e07262cb62786e0d7e1503815af905ca5588462edaab037025ea463029e16c5ac793799bc8b165660c911fdff1169c663abc14c723752e467d382a57b65d079200fb9a1e06a0509791ccdba34fa125bc3ee546ec8c7d53d9266364e69f9bb4bd36e9ec945fe8ada958a4a296c28f4"),
    (737, 0x5B, ""),
    (1079, 0x60, "dc48eafbf490d1ba5fb216b2b5bb9a1318dbf6088d9d86ea044e49dc98b110b305fb053a9fd6ff505a07024d6f67717a29c749806754b94b8f8c9dd97004e08bb4a632e52451f282751bd4ed0f0597a5d9fff1821b42c975e8a8fd4d3aea2d890bd7c5eca78989739d7f936b26e18226893117ebae33d10a9de66e6adb185f550dbaa03698d27070ea5c7c74bce1586fa53b6510211e55ea4311d02c084625c1bd12cc71a4cd2b6c5024d4fe67e0b7abc9e62c849fae7dd7d3a1cc4d34bcdaad927af403f997b612486601cddd383b83387276255e8bed6865267879b2ac304d8891bf6c5e85d3a8e0788683ec743b7ecdb5e256d7d4de6509dbe43b4aef0ea0faec82071cee1904e58f8fd056546804e891d2d056d82095165850f69c3d26394c703c37c7690086d73e3fb049230acac1478c2988c0398bde3daa48b3f410c20304f7c6b442d5055e8d4f983b06eaa88eb71bf3bb8d0b5d6c549c5b414f7997e6357f511c30aa98f4687315ea76f9520a5c7923567f3b90bf9c33d3eb7d90081ec88656e0542be56882577ea7366c65134cfcf3159ad4c2da05e417cd89ed73c80d8b7cf7721c3e972cd6a21d9eefbb92e555b853a898a8d155d82dbd70bfb88aa240f469e3a92cc99861d07256a48d32e7e56ae0df5977a275475305ffcb30a0b4529aa2d9ebb718997931bead8f5fd9a308cc1f663c714f4a19a841ba3b88a16e04c1f68dcca3431c188a6ea65bbe402806a7935b32dc328a1a94dc4d9809dd836e1630287f0fc79ca4257b4a98ae7818621ed02e61a7a3c3d24d5379f59b07d45fa79dc126272604de6ddc895ee216fabef85a9997260303bb7775dcc5124dd4d19787c29485d504ca05c96af9100400161df1b0a46cb677dc459fc25dc34d6108c4141b7abaf5357b5c6644be09374e5ef2ef6bcb7a40af5ccb1a189a139f00c64683e6bb48281f70c242be21f8f0d2816b3c6d96343e4db9b32604c7b23b1b0bc88e1ec02d733facb4986f2804560827f12b6097"),
    (1026, 0x5B, ""),
]

def pkt_join_extra(key, mask, first_order_id=4):
    out = []
    oid = first_order_id
    for cmd, mk, hx in _JOIN_EXTRA:
        out.append(build_pkt(cmd, bytes.fromhex(hx), key, mask,
                             reliable=True, order_id=oid, send_option=2,
                             flags=1, msg_key=mk))
        oid += 1
    return out

def pkt_ping(tick, key, mask, msg_key=None):
    if msg_key is None: msg_key = random.choice(PING_MSG_KEYS)
    body = _wv(tick & 0xFFFFFFFF) + b"\x00\x00\x00"
    return build_pkt(3, body, key, mask, reliable=False, order_id=0,
                     send_option=0, flags=0, msg_key=msg_key)

def pkt_idle(key, mask, msg_key=0x64):
    body = struct.pack("<I", int(time.time() * 1000) & 0xFFFFFFFF) + b"\x00" * 4
    return build_pkt(4, body, key, mask, reliable=False, order_id=0,
                     send_option=0, flags=1, msg_key=msg_key)


# ═══════════════════════════════════════════════════════════════════════
#  cmd=176 parser
# ═══════════════════════════════════════════════════════════════════════
def parse_player_sync(plain):
    if not plain: return 0, 0, (0.0, 0.0, 0.0)
    def _pos_from_bytes(b):
        if isinstance(b, (bytes, bytearray)) and len(b) >= 12:
            return struct.unpack("<fff", b[:12])
        return None
    def _pos_from_nested(b):
        if not isinstance(b, (bytes, bytearray)): return None
        try:
            pn, _ = _parse(b, 0)
            def _f(v):
                if isinstance(v, list): v = v[0] if v else b""
                if isinstance(v, (bytes, bytearray)) and len(v) >= 4:
                    return struct.unpack("<f", v[:4])[0]
                return 0.0
            return (_f(pn.get(1)), _f(pn.get(2)), _f(pn.get(3)))
        except Exception:
            return None
    try:
        node, _ = _parse(plain, 0)
        if isinstance(node, dict) and node:
            def g(f):
                v = node.get(f)
                if isinstance(v, list): return v[0] if v else None
                return v
            eid, aid, pos_raw = g(1), g(2), g(3)
            if isinstance(eid, int) and 0 < eid < 100000:
                pos = (_pos_from_bytes(pos_raw) or _pos_from_nested(pos_raw)
                       or (0.0, 0.0, 0.0))
                return int(eid), int(aid if isinstance(aid, int) else 0), pos
    except Exception:
        pass
    if len(plain) >= 24:
        try:
            eid, aid, x, y, z, _st = struct.unpack("<IIfffI", plain[:24])
            if 0 < eid < 100000:
                return int(eid), int(aid), (x, y, z)
        except Exception:
            pass
    if len(plain) >= 8:
        try:
            eid, aid = struct.unpack("<II", plain[:8])
            if 0 < eid < 100000:
                return int(eid), int(aid), (0.0, 0.0, 0.0)
        except Exception:
            pass
    return 0, 0, (0.0, 0.0, 0.0)


# ═══════════════════════════════════════════════════════════════════════
#  Recursive UDP-server finder
# ═══════════════════════════════════════════════════════════════════════
import re
_IP_PORT_RE = re.compile(rb"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(\d{1,5})")

def _valid_ip_port(host, port):
    try:
        parts = host.split(".")
        if len(parts) != 4: return False
        if not all(0 <= int(p) <= 255 for p in parts): return False
        n = int(port)
        if not (1 <= n <= 65535): return False
        if parts[0] in ("0", "127") and parts[3] == "1": return False
        return True
    except Exception:
        return False

def find_udp_server(tree, depth=0, _seen=None):
    if _seen is None: _seen = set()
    if id(tree) in _seen: return None
    _seen.add(id(tree))
    if depth > 10: return None
    if isinstance(tree, dict):
        for v in tree.values():
            if isinstance(v, str):
                h, s, p = v.partition(":")
                if s and _valid_ip_port(h, p): return v
            r = find_udp_server(v, depth + 1, _seen)
            if r: return r
    elif isinstance(tree, list):
        for item in tree:
            r = find_udp_server(item, depth + 1, _seen)
            if r: return r
    elif isinstance(tree, (bytes, bytearray)):
        m = _IP_PORT_RE.search(bytes(tree))
        if m:
            h = m.group(1).decode(); p = m.group(2).decode()
            if _valid_ip_port(h, p): return f"{h}:{p}"
        sub = parse_proto(bytes(tree))
        if sub: return find_udp_server(sub, depth + 1, _seen)
    return None

def _resolve_mask(raw):
    if raw and len(raw) >= 5:
        cand = raw[-5:]
        if sorted(cand) == list("01234"):
            info(f"mask resolved: {raw!r} → {cand!r}")
            return cand
    if raw: warn(f"mask {raw!r} invalid → {DEFAULT_MASK}")
    return DEFAULT_MASK


# ═══════════════════════════════════════════════════════════════════════
#  DNS
# ═══════════════════════════════════════════════════════════════════════
async def resolve_host(h):
    if not h: return h
    p = h.split(".")
    if len(p) == 4 and all(x.isdigit() and 0 <= int(x) <= 255 for x in p):
        return h
    try:
        inf = await asyncio.get_running_loop().getaddrinfo(h, None,
                                                          family=socket.AF_INET)
        if inf: return inf[0][4][0]
    except Exception: pass
    return h


# ═══════════════════════════════════════════════════════════════════════
#  Login chain
# ═══════════════════════════════════════════════════════════════════════
def _oauth(uid, pwd):
    r = _request("POST", OAUTH_URL, headers={
        "User-Agent": "GarenaMSDK/4.0.19P9(SM-M526B ;Android 13;en;IN;)",
        "Content-Type": "application/x-www-form-urlencoded",
    }, data={
        "uid": uid, "password": pwd, "response_type": "token",
        "client_type": "2", "client_secret": CLIENT_SECRET, "client_id": APP_ID,
    }, timeout=20, verify=TLS_VERIFY)
    if r.status_code != 200:
        raise RuntimeError(f"OAuth HTTP {r.status_code}: {r.text[:200]}")
    j = r.json()
    oid, at = j.get("open_id"), j.get("access_token")
    if not oid or not at:
        raise RuntimeError(f"OAuth missing: {j}")
    return oid, at

# 680-byte device blob (field 108) captured verbatim from the latest client
# MajorLogin/GetLoginData payload ("GGRE" magic + opaque device data).
_DEVICE_BLOB = bytes.fromhex(
    "474752450101010074020000f9e6ab7b0df8365c852931a1d41013916f8df0a66cdd4f191629d6953841e51e7319714d35733f1ac2f89217c3ee53041ea66453"
    "6547031ef01f95e77eaee30948ffde706afa95d9b28a79188118768102a711cac65a8f1c4e118cdbd2d4f850126735f5497f2815052ae8f9717c45d2fa991004"
    "97543b23e3ec2c312662b2419c51ba3bbadcaa359fae810a06be9ccbadbfa462ecd74bc6c18d16d9154065be9b4cfa3fbf4c27a4c95f7deb3861ae67c80935a6"
    "fbdcd61a9e1f8b25aa7f76bb9911c5fa3bc7b27074f47f4e6f90a2896013707cc2b6b480047063962bd66dbe5376c8b28c6b129ed55790b6533682ec18890621"
    "395fe9f715bbd6ee951beb1ebc2e6ef6bb69f858249628d6792b8d9b12c1523c550a76379b848a2573b1d1be699a8c9e8c68c42ff9fe780406f8f1c33fd9778d"
    "69ed5b6573fe9bb4c10d7e71c51501198f5725e3a95b8b3d380d4e3d642a5224dc80cbe8026e729c4b5370545c06ac1bae05be3ee8d02732a46dc764b8ee8bcb"
    "1335f16022985e821801c79528bc792a8dc01d11d62e610e7b9bad4dff737347c5643ae64e5fb0465ffe432975be6e973cda879a1291dd14803691c54bccbcf1"
    "1f8960565e3b465d23adb89534dc7115c81aa3d9b5c54cd0874111352d47dc740ecdcd3993d4c8211e45c2c63dd7c6a23b76eb543bb6502a4dd62439c5eb2712"
    "25336799a664d680cba540e7ba1699d7d2c8d4ce9b8abb9bc71f74609a4a1ead24b20d8fe41bf30a52c0181d8436cf477107c21620e9d89359f20d5a88480f54"
    "c4b0c0124e095c1299d39834640a60f8668a73856f8692e4a158038a88c9db92ba9db7b1477f5afe4ff2dd30dbb45c7e5bc9aaaeb5e5d986c191754635727ff6"
    "845b23365337d60553394a766a41648c6970db74488bd4ba17795bb36defdb2239204ee6a3d07abc")

def _build_major(open_id, at, platform="4", region=REGION):
    now = str(datetime.now())[:-7]
    return _serialize({
        3: now, 4: "free fire", 5: 4, 7: CLIENT_VERSION,
        8: "Android OS 10 / API-29 (QKQ1.190828.002)", 9: "Handheld",
        10: "Vi India", 11: "CarrierDataNetwork", 12: 1080, 13: 2340, 14: "409",
        15: "ARM64 FP ASIMD AES VMH | 3052 | 10", 16: 4086,
        17: "Adreno (TM) 640", 18: "OpenGL ES 3.2 v1.r42p1",
        19: "Google|34b05560-0abf-4641-bbfa-9f7f494c95ff",
        20: "182.69.243.141", 21: "hi", 22: open_id, 23: str(platform),
        24: "Handheld", 25: "MI 9 SE", 26: region.upper(),
        29: at, 30: 1, 41: "Vi India", 42: "CarrierDataNetwork",
        57: "1ac4b80ecf0478a44203bf8fac6120f5",
        60: 84552, 61: 72757, 62: 4425, 63: 2992, 64: 72757,
        65: 84552, 66: 72757, 67: 84552, 73: 2,
        74: "/data/app/~~p7Uh_JDc-8hCjRgLvsaRqg==/com.garena.game.ffi-com74619==/lib/arm64",
        76: 2, 77: "8f5243298552d35a99f44ee9a6bb3b6f|/data/app/~~p7Uh_JDc-8hCjRgLvsaRqg==/com.garena.game.ffi-com98409==/base.apk", 78: 2, 79: 2,
        81: "64", 83: "2019121492", 85: 3,
        86: "OpenGLES3", 87: 8191, 88: 4,
        92: 8780, 93: "android",
        94: "7428b253de6c1640148c604a1ebbfebdfa",
        95: 111207, 96: '{"cur_rate":[60,45,90],"support_etc2":true}',
        97: 1, 99: str(platform), 100: str(platform),
        104: 12780, 105: 1,
        106: "https://dl-tata.freefireind.in/live/ABHotUpdates/|https://core-tata.freefireind.in/live/ABHotUpdates/|ac2c27398b1d5d95a4b6b6e04fa94066",
        107: "1.1686d744a88f55b9",
    })

def _extract_major(raw):
    for off in (0, 64):
        if len(raw) <= off: continue
        root = parse_proto(raw[off:])
        jwt = _first(root, 8)
        if isinstance(jwt, bytes):
            try: jwt = jwt.decode("utf-8", "ignore")
            except Exception: jwt = None
        if not (isinstance(jwt, str) and jwt.count(".") == 2 and len(jwt) > 100):
            continue
        def _b(f):
            v = _first(root, f)
            if isinstance(v, (bytes, bytearray)) and len(v) == 16: return bytes(v)
            if isinstance(v, str) and len(v) == 32:
                try: return bytes.fromhex(v)
                except Exception: pass
            return None
        key, iv = _b(22), _b(23)
        if not key or not iv: continue
        acc = to_int(_first(root, 1), 0)
        kts = to_int(_first(root, 21), int(time.time()))
        return jwt, key, iv, acc, kts
    raise RuntimeError("JWT/keys not found in MajorLogin")

def _major_login(open_id, at):
    body = aes_enc(_build_major(open_id, at, "4"))
    r = _request("POST", MAJOR_LOGIN_URL, data=body, headers={
        "Host": "loginbp.ppmainecoonghj.com",
        "User-Agent": "UnityPlayer/2022.3.47f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "Accept": "*/*", "X-GA-SV": str(int(time.time())),
        "Authorization": "Bearer ", "X-GA": "v1 1",
        "ReleaseVersion": RELEASE_VERSION,
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2022.3.47f1",
        "Content-Length": str(len(body)),
    }, timeout=30, verify=TLS_VERIFY)
    if r.status_code != 200:
        raise RuntimeError(f"MajorLogin HTTP {r.status_code}")
    return _extract_major(r.content)

def _get_login_data(jwt, open_id, at):
    body = aes_enc(_serialize({
        3: time.strftime("%Y-%m-%d %H:%M:%S"),
        4: "free fire", 5: 1, 7: "1.135.3",
        8: "Android OS 10 / API-29 (QKQ1.190828.002/V12.0.3.0.QFBCNXM)",
        9: "Handheld",
        10: "Singtel", 11: "WIFI", 12: 1280, 13: 720, 14: "320",
        15: "ARM64 FP ASIMD AES | 2256 | 8", 16: 5618,
        17: "Mali-G610",
        18: "OpenGL ES 3.2 v1.g12p0-01eac0.d80164e2f5b37cc3667103831c67a8c0",
        19: "Google|c59691bd-9018-493a-9265-77e452c9685e",
        20: "69.17.15.181", 21: "en", 22: open_id, 23: "4", 24: "Handheld",
        25: "Xiaomi MI 9 SE",
        29: at, 30: 1, 41: "Singtel", 42: "WIFI",
        57: "7428b253defc164018c604a1ebbfebdf",
        60: 51974, 61: 15445, 62: 2107, 64: 15573,
        65: 51974, 66: 15573, 67: 51974, 73: 1,
        74: "/data/app/com.garena.game.ffi-_qOqfEiPn62i770BVuEIqg==/lib/arm64", 76: 3, 77: "c36f629f511d029e451d306176defc22|/data/app/com.garena.game.ffi-_qOqfEiPn62i770BVuEIqg==/base.apk", 78: 3, 79: 2,
        81: "64", 83: "2019121492",
        86: "OpenGLES2", 87: 4095, 88: 4,
        90: "Memphis", 91: "TN", 92: 12862, 93: "android_max",
        94: "KqsHTyZ1qCN3SwgTaxpYptJDnON50AgjEYkamKVH2uiGn5odITjnZJhGwoTfx5//D3Q8Orn2XECnF3FZKoqL/DIs3EeUN+3ii7Gv0DyQQI2/BlRN",
        95: 21111107, 96: '{"cur_rate":[60,45,30],"support_etc2":false}',
        97: 1, 98: 1, 99: "0", 100: "4", 102: "",
        104: 95200, 105: 1,
        106: "https://dl-tata.freefireind.in/live/ABHotUpdates/|https://core-tata.freefireind.in/live/ABHotUpdates/|6a424c8e961f5b2ca2bb70259b5a2685",
        107: "1.caeafc5795425ebd",
        108: _DEVICE_BLOB,
    }))
    r = _request("POST", f"https://{GETLOGIN_HOST}/GetLoginData", data=body, headers={
        "Host": GETLOGIN_HOST,
        "User-Agent": "UnityPlayer/2022.3.47f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
        "Accept": "*/*", "X-GA-SV": str(int(time.time())),
        "Authorization": f"Bearer {jwt}", "X-GA": "v1 1",
        "ReleaseVersion": RELEASE_VERSION,
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2022.3.47f1",
        "Content-Length": str(len(body)),
    }, timeout=20, verify=TLS_VERIFY)
    if r.status_code != 200:
        raise RuntimeError(f"GetLoginData HTTP {r.status_code}")
    raw = r.content
    for off in (0, 64):
        if len(raw) <= off: continue
        root = parse_proto(raw[off:])
        online = _first(root, 14)
        if isinstance(online, bytes):
            try: online = online.decode("utf-8", "ignore")
            except Exception: online = ""
        if isinstance(online, str) and ":" in online:
            return {"online": online,
                    "region": to_str(_first(root, 3), REGION).upper(),
                    "nickname": to_str(_first(root, 4), "")}
    raise RuntimeError("no online_ip_port in GetLoginData")

def login(uid, pwd):
    oid, at = _oauth(uid, pwd)
    jwt, key, iv, acc, kts = _major_login(oid, at)
    gld = _get_login_data(jwt, oid, at)
    host, port = gld["online"].rsplit(":", 1)
    return {"jwt": jwt, "key": key, "iv": iv, "acc_id": acc, "kts": kts,
            "host": host, "port": int(port),
            "region": gld["region"], "nickname": gld["nickname"]}


# ═══════════════════════════════════════════════════════════════════════
#  TCP framing
# ═══════════════════════════════════════════════════════════════════════
class FrameReader:
    def __init__(self, r):
        self.r = r; self.buf = b""
    async def _fill(self, n, t):
        if len(self.buf) >= n: return True
        end = time.time() + t
        while len(self.buf) < n:
            rem = end - time.time()
            if rem <= 0: return False
            try:
                ch = await asyncio.wait_for(self.r.read(65536), timeout=rem)
            except asyncio.TimeoutError:
                return False
            if not ch: return False
            self.buf += ch
        return True
    async def next_frame(self, timeout=1.5):
        if not await self._fill(5, timeout): return None
        op = self.buf[:2]
        ln = int.from_bytes(self.buf[2:5], "big")
        if ln <= 0 or ln > 200000:
            self.buf = self.buf[1:]; return None
        if not await self._fill(5 + ln, timeout): return None
        p = self.buf[5:5+ln]; self.buf = self.buf[5+ln:]
        return op, p

def region_byte(region):
    r = str(region).upper()
    return 0x19 if r == "BD" else 0x14 if r == "IND" else 0x15

def tcp_frame(opcode_hex, plain, key, iv):
    enc = aes_enc(plain, key, iv)
    return bytes.fromhex(opcode_hex) + len(enc).to_bytes(4, "big") + enc


# ═══════════════════════════════════════════════════════════════════════
#  TCP heartbeat
# ═══════════════════════════════════════════════════════════════════════
async def tcp_heartbeat(writer, stop, s, interval=1.0):
    hb = tcp_frame("0e14", bytes.fromhex("080f"), s["key"], s["iv"])
    while not stop.is_set():
        try:
            if writer.is_closing(): return
            writer.write(hb); await writer.drain()
        except Exception:
            return
        try:
            await asyncio.wait_for(stop.wait(), timeout=interval); return
        except asyncio.TimeoutError: pass


#  Workshop likes (Free Fire client API)
# ═══════════════════════════════════════════════════════════════════════
WORKSHOP_HOST_OVERRIDE = os.environ.get("XNF_WORKSHOP_HOST", "").strip()


def workshop_host(region: str = "") -> str:
    """Workshop API host.

    Default is the established client host (clientbp.freefireind.in).
    Set XNF_WORKSHOP_HOST to switch without a code change.
    """
    if WORKSHOP_HOST_OVERRIDE:
        return WORKSHOP_HOST_OVERRIDE
    return GETLOGIN_HOST


def _workshop_headers(jwt: str, host: str = GETLOGIN_HOST) -> dict:
    return {
        "Host": host,
        "User-Agent": "Dalvik/2.1.0 (Linux; U; Android 13; A063 Build/TKQ1.221220.001)",
        "Accept": "*/*", "X-GA-SV": str(int(time.time())),
        "Authorization": f"Bearer {jwt}", "X-GA": "v1 1",
        "ReleaseVersion": RELEASE_VERSION,
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2018.4.11f1",
        "Accept-Encoding": "gzip",
    }


_WORKSHOP_AUTHOR_CACHE = {"ts": 0.0, "map": {}}


def _workshop_author_lookup(jwt: str, map36: str, host: str = GETLOGIN_HOST):
    """Scan workshop lists for map36 -> numeric author id (entry field 2)."""
    now = time.time()
    cache = _WORKSHOP_AUTHOR_CACHE
    if now - cache["ts"] > 600 or not cache["map"]:
        found = {}
        for path in ("GetWorkshopLatestInfo", "GetWorkshopRecommendationInfo"):
            try:
                body = aes_enc(_serialize({}))
                r = _request("POST", f"https://{host}/{path}", data=body,
                             headers=_workshop_headers(jwt, host),
                             timeout=30, verify=TLS_VERIFY)
                if r.status_code != 200:
                    continue
                root = parse_proto(r.content)
                entries = root.get(1)
                if isinstance(entries, dict):
                    entries = [entries]
                for e in entries or []:
                    if not isinstance(e, dict):
                        continue
                    ent = e.get(1) if isinstance(e.get(1), dict) else e
                    if isinstance(ent, dict) and ent.get(56) and ent.get(2):
                        found[str(ent[56])] = int(ent[2])
            except Exception:
                continue
        if found:
            cache["map"] = found
            cache["ts"] = now
    return cache["map"].get(str(map36))


def _workshop_search(jwt: str, code6: str, host: str = GETLOGIN_HOST):
    """SearchWorkshopCode -> entry (f56 = map36, f2 = author id)."""
    try:
        body = aes_enc(_serialize({1: str(code6)}))
        r = _request("POST", f"https://{host}/SearchWorkshopCode", data=body,
                     headers=_workshop_headers(jwt, host), timeout=30,
                     verify=TLS_VERIFY)
        if r.status_code != 200:
            return None
        root = parse_proto(r.content)
        entries = root.get(2)
        if isinstance(entries, dict):
            entries = [entries]
        for e in entries or []:
            if isinstance(e, dict):
                ent = e.get(1) if isinstance(e.get(1), dict) else e
                if isinstance(ent, dict) and ent.get(56):
                    return ent
    except Exception:
        pass
    return None


def _workshop_target(jwt: str, workshop_code: str, host: str):
    """Normalise a workshop code and resolve (bare map id, author id)."""
    code = str(workshop_code or "").strip()
    if not code:
        raise RuntimeError("workshop code empty hai")
    bare = code
    upper = bare.upper()
    if upper.startswith("#FREEFIRE"):
        bare = bare[9:]
    elif upper.startswith("FREEFIRE"):
        bare = bare[8:]
    bare = bare.split("/")[0].strip()
    if bare.startswith("#"):
        bare = bare[1:].strip()

    author = None
    if len(bare) == 6:
        ent = _workshop_search(jwt, bare, host)
        if ent:
            bare = str(ent.get(56) or bare)
            if ent.get(2):
                author = int(ent[2])
    if len(bare) == 36 and not author:
        try:
            author = _workshop_author_lookup(jwt, bare, host)
        except Exception:
            author = None
    return bare, author


def _workshop_action(jwt: str, endpoint: str, workshop_code: str,
                     host: str, scheme: str = "https") -> dict:
    bare, author = _workshop_target(jwt, workshop_code, host)
    fields = {1: bare}
    if author:
        fields[2] = int(author)
    body = aes_enc(_serialize(fields))
    headers = _workshop_headers(jwt, host)
    headers["Content-Length"] = str(len(body))
    r = _request("POST", f"{scheme}://{host}/{endpoint}", data=body,
                 headers=headers, timeout=30, verify=TLS_VERIFY)
    if r.status_code != 200:
        hits = [h.decode("utf-8", "ignore")
                for h in re.findall(rb"[\x20-\x7e]{6,}", r.content or b"")]
        extra = (" · server: " + " | ".join(hits[:3])) if hits else ""
        raise RuntimeError(
            f"{endpoint} HTTP {r.status_code} "
            f"fields={sorted(fields.keys())}{extra} (len={len(r.content)})")
    return {"status": r.status_code,
            "sent": sorted(fields.keys()),
            "fields": sorted(parse_proto(r.content).keys())}


def send_workshop_like(jwt: str, workshop_code: str, host: str = None) -> dict:
    """POST /SendWorkshopLike with {1: bare map id, 2: author id}."""
    return _workshop_action(jwt, "SendWorkshopLike", workshop_code,
                            host or GETLOGIN_HOST)



def send_workshop_api(jwt: str, workshop_code: str, api_url: str) -> dict:
    """Call the admin-configured workshop Like API URL."""
    parts = urlsplit(str(api_url or "").strip())
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise RuntimeError("invalid workshop API URL")
    endpoint = parts.path.strip("/")
    if not endpoint:
        raise RuntimeError("workshop API URL has no path")
    return _workshop_action(jwt, endpoint, workshop_code, parts.netloc,
                            parts.scheme)