#!/usr/bin/env python3
"""Live check: MovieBoxHD links must be real media, not the 23s bumper.

Mirrors the provider: random device identity, host fallback, one identity
rotation on soft-ban (401/406/441), same playable-URL filter. Failures
raise SystemExit with the actual host/status, never a bare assert.
"""
import argparse
import base64, codecs
import hashlib
import hmac
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import ipaddress
import socket
import uuid

DEADLINE = None  # set in main guard

def _reject_const(x): raise ValueError(x)
def decode_body(raw):
    if raw.startswith(codecs.BOM_UTF32_LE) or raw.startswith(codecs.BOM_UTF32_BE):
        return raw.decode("utf-32", "replace")
    if raw.startswith(codecs.BOM_UTF16_LE) or raw.startswith(codecs.BOM_UTF16_BE):
        return raw.decode("utf-16", "replace")
    if len(raw) > 7 and raw[1:4] == b"\x00\x00\x00" and raw[5:8] == b"\x00\x00\x00":
        return raw.decode("utf-32-le", "replace")
    if len(raw) > 3 and raw[1:2] == b"\x00" and raw[3:4] == b"\x00":
        return raw.decode("utf-16-le", "replace")
    if len(raw) > 3 and raw[0:1] == b"\x00" and raw[2:3] == b"\x00":
        return raw.decode("utf-16-be", "replace")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("cp1252", "replace")

def json_loads_strict(t):
    if isinstance(t, bytes):
        t = decode_body(t)
    try:
        return json.loads(t, parse_constant=_reject_const)
    except Exception:
        try:
            obj, _ = json.JSONDecoder(parse_constant=_reject_const).raw_decode(t.lstrip())
            return obj
        except Exception:
            try:
                obj, _ = json.JSONDecoder(parse_constant=_reject_const).raw_decode(t.lstrip().replace("'", chr(34)))
                return obj
            except Exception:
                _qs = []
                def _keep(m):
                    _g=m.group(0); _qs.append(chr(34)+_g[1:-1].replace(chr(92)+chr(39),chr(39)).replace(chr(34),chr(92)+chr(34))+chr(34) if _g.startswith(chr(39)) else _g); return chr(34)+chr(0)+str(len(_qs)-1)+chr(0)+chr(34)
                _t = re.sub(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', _keep, t)
                _u = re.sub(r'/\*.*?\*/', '', _t, flags=re.S); _u = re.sub(r'(?m)(^|[\s,{\[\"0-9])//.*$', r'\1', _u); _u = re.sub(r'([:\[,])\s*([+-]?)0*(\d+)(\.\d+)?([eE][+-]?\d+)?\b', lambda m: m.group(1)+' '+(m.group(2) if m.group(2)=='-' else '')+m.group(3)+(m.group(4) or '')+(m.group(5) or ''), _u); _u = re.sub(r'([:\[,])\s*([+-]?)\.(\d+)', lambda m: m.group(1)+' '+(m.group(2) if m.group(2)=='-' else '')+'0.'+m.group(3), _u); _u = re.sub(r'(\d)\.([,}\]])', r'\1.0\2', _u)
                _u = re.sub(r'([{,;]\s*)([A-Za-z_][\w]*)(\s*)[:=]', r'\1"\2"\3:', _u)
                _u = re.sub(r',\s*([}\]])', r'\1', _u.replace(';', ','))
                _u = re.sub(r':\s*([A-Za-z_][\w :/.\-@+#%&?=\']*?)(\s*[,}])', r': "\1"\2', _u)
                _u = re.sub(chr(34)+chr(0)+r'(\d+)'+chr(0)+chr(34), lambda m: _qs[int(m.group(1))], _u)
                obj, _ = json.JSONDecoder(parse_constant=_reject_const).raw_decode(_u.lstrip())
                return obj


def check_deadline(where):
    if DEADLINE and time.monotonic() > DEADLINE:
        raise SystemExit(f"FAIL: deadline exceeded at {where}")

HOSTS = ["https://api6.aoneroom.com", "https://api5.aoneroom.com", "https://api4.aoneroom.com",
         "https://api4sg.aoneroom.com", "https://api3.aoneroom.com", "https://api6sg.aoneroom.com",
         "https://api.inprovider.com"]
KEY = base64.b64decode(base64.b64decode("NzZpUmwwN3MweFNOOWpxbUVXQXQ3OUVCSlp1bElRSXNWNjRGWnIyTw==").decode())
UA = "com.community.oneroom/50020042 (Linux; U; Android 14; en_IN; 22101316G; Build/UD1A.230803.041; Cronet/145.0.7582.0)"
SID = "7576700355313287640"  # Parasite
SERIES_SID = "1959098083447292888"  # Alas Roban: The Series
WEB = "https://movie-box.co"
token = [None]
client_info = [None]


def read_capped(r, n):
    chunks = []; total = 0
    while total < n:
        if DEADLINE and time.monotonic() > DEADLINE:
            raise SystemExit("FAIL: deadline exceeded while reading body")
        chunk = r.read(min(65536, n - total))
        if not chunk:
            break
        chunks.append(chunk); total += len(chunk)
    return b''.join(chunks)


def check(cond, msg):
    if not cond:
        raise SystemExit(f"FAIL: {msg}")


def new_identity():
    token[0] = None
    client_info[0] = json.dumps({"package_name": "com.community.oneroom", "version_name": "3.0.03.0529.03",
        "version_code": 50020042, "os": "android", "os_version": "14",
        "device_id": uuid.uuid4().hex, "install_store": "official",
        "gaid": str(uuid.uuid4()), "brand": "xiaomi", "model": "22101316G",
        "system_language": "en", "net": "NETWORK_WIFI", "region": "US", "timezone": "Asia/Jakarta",
        "sp_code": ""}, separators=(",", ":"))


def _java_float(v):
    if v != v:
        return "NaN"
    if v in (float("inf"), float("-inf")):
        return "Infinity" if v > 0 else "-Infinity"
    ax = abs(v)
    if ax != 0 and (ax >= 1e7 or ax < 1e-3):
        if ax == 5e-324:
            return "-4.9E-324" if v < 0 else "4.9E-324"
        r = repr(v)
        if "e" in r:
            m, e = r.split("e")
        else:
            sign = "-" if v < 0 else ""
            digits = r.lstrip("-").replace(".", "").rstrip("0") or "0"
            e = str(int(ax.__floor__()).__str__().__len__() - 1) if ax >= 1 else None
            if e is None:
                frac = r.split(".")[1]
                lead = len(frac) - len(frac.lstrip("0"))
                e = str(-lead - 1)
                digits = frac.lstrip("0").rstrip("0")
            m = sign + digits[0] + ("." + digits[1:] if len(digits) > 1 else ".0")
        if "." not in m:
            m += ".0"
        return f"{m}E{int(e)}"
    return repr(v)


def absorb(x_user):
    if not x_user or not json_depth_ok(x_user):
        return
    try:
        t = json_loads_strict(x_user).get("token")
    except Exception:
        return
    if isinstance(t, (list, dict)): t = java_dumps(t)
    elif isinstance(t, bool): t = "true" if t else "false"
    elif isinstance(t, int): t = str(t) if -2**63 <= t < 2**63 else (_java_float(float(t)) if abs(t) < 10**308 else ("Infinity" if t > 0 else "-Infinity"))
    elif isinstance(t, float):
        t = _java_float(t)
    if isinstance(t, str) and t and t.lower() != "null" and len(t) <= 4096 and all(33 <= ord(c) <= 126 for c in t):
        token[0] = t


def json_depth_ok(raw):
    depth = 0; in_str = False; esc = False; quote = '"'
    text = raw.decode("utf-8", "ignore") if isinstance(raw, bytes) else str(raw)
    text = re.sub(r'/\*.*?\*/', '', text, flags=re.S)
    text = re.sub(r'(?m)(^|[\s,{\[])//.*$', r'\1', text)
    for ch in text:
        if in_str:
            if esc: esc = False
            elif ch == "\\": esc = True
            elif ch == quote: in_str = False
        elif ch in "\"'": in_str = True; quote = ch
        elif ch in "{[":
            depth += 1
            if depth > 100: return False
        elif ch in "}]": depth -= 1
    return True


def java_dumps(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return java_str(v)
    if isinstance(v, str):
        return re.sub(r"\\u(d[89a-f][0-9a-f]{2})", lambda m: chr(int(m.group(1), 16)), json.dumps(v, ensure_ascii=False).replace("/", "\\/"))
    if isinstance(v, list):
        return "[" + ",".join(java_dumps(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ",".join(json.dumps(str(k), ensure_ascii=False).replace("/", "\\/") + ":" + java_dumps(x) for k, x in v.items()) + "}"
    return "null"


def len16(s):
    return sum(2 if ord(c) > 0xFFFF else 1 for c in s)



def java_str(v):
    # Mirror JSONObject.optString numeric coercion (Java Double.toString).
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        if -2**63 <= v < 2**63:
            return str(v)
        try:
            return _java_float(float(v))
        except OverflowError:
            return "Infinity" if v > 0 else "-Infinity"
    if isinstance(v, float):
        return _java_float(v)
    if isinstance(v, (list, dict)):
        return java_dumps(v)
    return v if isinstance(v, str) else ""


_KTRIM = " \t\n\r\x0b\x0c\x1c\x1d\x1e\x1f\u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000"
def ktrim(s):
    return s.strip(_KTRIM)


def clean_id(v):
    if v is None:
        return None
    if isinstance(v, bool):
        v = "true" if v else "false"
    if isinstance(v, (list, dict)):
        v = java_dumps(v)
    if isinstance(v, float):
        s = _java_float(v)
    elif isinstance(v, int) and not -2**63 <= v < 2**63:
        try:
            s = _java_float(float(v))
        except OverflowError:
            s = "Infinity" if v > 0 else "-Infinity"
    else:
        s = ktrim(java_str(v))
    if not s or s.lower() in ("null","undefined","nan","0","-1","0.0") or len16(s) > 100 or any(c in "|/" or ord(c) <= 32 or ord(c) == 127 for c in s):
        return None
    return s

def dicts(v):
    return [x for x in v[:10000] if isinstance(x, dict)] if isinstance(v, list) else []

def public_host(url):
    # Server-supplied URLs must not make this dev script hit LAN hosts.
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return False
    if parts.scheme not in ("http", "https"):
        return False
    try:
        if parts.port is not None and not 1 <= parts.port <= 65535:
            return False
    except ValueError:
        return False
    host = parts.hostname or ""
    try:
        infos = socket.getaddrinfo(host, None)
    except Exception:
        return False
    return bool(infos) and all(ipaddress.ip_address(i[4][0].split("%")[0]).is_global for i in infos)

class _GuardedRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not public_host(newurl):
            raise urllib.error.URLError(f"redirect to non-public host: {newurl}")
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        old_p, new_p = urllib.parse.urlsplit(req.full_url), urllib.parse.urlsplit(newurl)
        _port = lambda p: p.port or (443 if p.scheme == "https" else 80)
        if new is not None and ((new_p.hostname, _port(new_p)) != (old_p.hostname, _port(old_p))
                or (old_p.scheme == "https" and new_p.scheme == "http")):
            new.headers = {k: v for k, v in new.headers.items()
                           if k.lower() not in ("authorization", "x-tr-signature", "x-client-token", "x-client-info", "cookie")}
        return new

_OPENER = urllib.request.build_opener(_GuardedRedirect)
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None
_API_OPENER = urllib.request.build_opener(_NoRedirect)

def guarded_open(req, timeout=30):
    check_deadline("guarded_open")
    url = req.full_url if hasattr(req, "full_url") else req
    if not public_host(url):
        raise urllib.error.URLError(f"non-public host: {urllib.parse.urlsplit(url).hostname}")
    return _OPENER.open(req, timeout=timeout)


def retry_after(value):
    if not value:
        return 0
    try:
        return min(max(int(value), 0), 30)
    except ValueError:
        pass
    try:
        import email.utils
        when = email.utils.parsedate_to_datetime(value)
        return min(max(int(when.timestamp() - time.time()), 0), 30)
    except Exception:
        return 0

_boot_at = [0.0]
def request(path, body=None, bootstrap=False):
    if bootstrap:
        _boot_at[0] = time.monotonic()
    elif not token[0] and time.monotonic() - _boot_at[0] > 300:
        _boot_at[0] = time.monotonic()
        try:
            request("/wefeed-mobile-bff/tab-operating?page=1&tabId=0&version=", bootstrap=True)
        except SystemExit:
            pass
    errors = []
    for round_ in range(2):
        ban = False
        for host in HOSTS:
            if DEADLINE and time.monotonic() > DEADLINE:
                raise SystemExit(f"FAIL: deadline exceeded for {path}: {'; '.join(errors)}")
            url = host + path
            ts = int(time.time() * 1000)
            b = body.encode() if body is not None else None
            p = urllib.parse.urlsplit(url)
            pairs = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
            names = sorted({k for k, _ in pairs})
            canon = p.path + ("?" + "&".join(f"{k}={v}" for k in names for k2, v in pairs if k2 == k) if names else "")
            ct = "application/json; charset=utf-8" if b is not None else "application/json"
            canonical = "\n".join(["POST" if b is not None else "GET", "application/json", ct,
                str(len(b)) if b is not None else "", str(ts),
                hashlib.md5(b[:102400]).hexdigest() if b is not None else "", canon])
            sig = base64.b64encode(hmac.new(KEY, canonical.encode(), hashlib.md5).digest()).decode()
            headers = {"User-Agent": UA, "Accept": "application/json", "Content-Type": ct,
                "x-client-token": f"{ts}," + hashlib.md5(str(ts)[::-1].encode()).hexdigest(),
                "x-tr-signature": f"{ts}|2|{sig}", "x-client-info": client_info[0], "x-client-status": "0"}
            if not bootstrap and token[0]:
                headers["Authorization"] = "Bearer " + token[0]
            try:
                with _API_OPENER.open(urllib.request.Request(url, data=b, headers=headers), timeout=30) as r:
                    absorb(r.headers.get("x-user"))
                    if r.status != 200:
                        errors.append(f"{host} HTTP {r.status}")
                        continue
                    _raw = read_capped(r, 8_388_609)
                    if len(_raw) > 8_388_608 or not json_depth_ok(_raw):
                        errors.append(f"{host} body too large/deep")
                        continue
                    _txt = decode_body(_raw)
                    root = json_loads_strict(_txt) if ktrim(_txt) or not bootstrap else {}
                    if isinstance(root, dict):
                        return root
                    errors.append(f"{host} non-object JSON root")
                    continue
            except urllib.error.HTTPError as e:
                absorb(e.headers.get("x-user") if e.headers else None)
                try: e.close()
                except Exception: pass
                errors.append(f"{host} HTTP {e.code}")
                if e.code == 429 and e.headers:
                    wait = retry_after(e.headers.get("Retry-After"))
                    if DEADLINE:
                        wait = min(wait, max(0, int(DEADLINE - time.monotonic())))
                    if wait > 0:
                        time.sleep(wait)
                if e.code in (401, 406, 441):
                    ban = True
                    break
                # Any other failure may be host-specific: next host.
            except Exception as e:
                errors.append(f"{host} {type(e).__name__}: {e}")
        if round_ == 0 and ban:
            new_identity()
            if not bootstrap:
                try:
                    request("/wefeed-mobile-bff/tab-operating?page=1&tabId=0&version=", bootstrap=True)
                except SystemExit:
                    pass
            continue
        break
    raise SystemExit(f"FAIL: all hosts failed for {path}: {'; '.join(errors)}")


def playable(url):
    # Same filter as MovieBoxHDProvider.isPlayableUrl (scheme check is
    # case-sensitive there, marker check is on the lowercased URL).
    if not isinstance(url, str):
        return False
    if len16(url) > 8192 or any(ord(c) <= 32 or ord(c) == 127 for c in url):
        return False
    if not (url.lower().startswith("http://") or url.lower().startswith("https://")):
        return False
    authority = url.split("://", 1)[1].split("/")[0].split("\\")[0].split("?")[0].split("#")[0]
    if "@" in authority:
        return False
    if authority.startswith("["):
        close = authority.find("]")
        if close <= 1:
            return False
        inside = authority[1:close]
        if ":" not in inside or any(c not in "0123456789abcdefABCDEF:." for c in inside):
            return False
        if inside.count(":") < 2 and "::" not in inside:
            return False
        if inside.count("::") > 1 or ":::" in inside or (inside.startswith(":") and not inside.startswith("::")) or \
           (inside.endswith(":") and not inside.endswith("::")):
            return False
        if any(len(g) > 4 if "." not in g else any(len(o) > 3 for o in g.split(".")) for g in inside.split(":")):
            return False
        low6 = ":".join((g.lstrip("0") or "0") if g and "." not in g else g for g in inside.lower().split(":"))
        if low6.startswith("64:ff9b:"):
            _parts = [g for g in low6.split(":") if g]
            if len(_parts) >= 2 and "." not in low6:
                _hi = int(_parts[-2], 16); _o1, _o2 = _hi >> 8, _hi & 255
                if _o1 in (0, 10, 127) or (_o1 == 172 and 16 <= _o2 <= 31) or \
                   (_o1 == 192 and _o2 == 168) or (_o1 == 169 and _o2 == 254) or \
                   (_o1 == 100 and 64 <= _o2 <= 127) or (_o1 == 198 and _o2 in (18, 19)) or (_o1 == 192 and _o2 == 0) or (_o1 == 192 and _o2 == 2) or (_o1 == 198 and _o2 == 51) or (_o1 == 203 and _o2 == 113) or (_o1 == 198 and _o2 == 51) or (_o1 == 203 and _o2 == 113) or _o1 >= 224:
                    return False
        if low6 in ("::1", "0:0:0:0:0:0:0:1", "::") or low6.startswith(("fe8", "fe9", "fea", "feb", "fc", "fd", "ff")):
            return False
        if "." in low6:
            _head = [int(g, 16) for g in low6.split(":") if g and "." not in g]
            if _head and 0xfec0 <= _head[0] <= 0xfeff:
                return False
            _mapped = bool(_head) and (_head[0] == 0xffff or _head == [0x64, 0xff9b] or _head == [0x64, 0xff9b, 0, 0, 0, 0] or (len(_head) == 6 and all(g == 0 for g in _head[:5]) and _head[5] == 0xffff) or _head == [0, 0xffff] or _head == [0, 0, 0xffff] or _head == [0x64, 0xff9b, 0])
            if len(_head) >= 2 and _head[0] == 0x3fff and _head[1] < 0x1000:
                return False
            if len(_head) == 1 and _head[0] == 0x3fff:
                return False
            if low6.startswith("::") and not low6.startswith("::ffff:"):
                return False
            if not _mapped and _head and not 0x2000 <= _head[0] <= 0x3fff:
                return False
            if len(_head) >= 3 and _head[0] == 0x64 and _head[1] == 0xff9b and _head[2] == 1:
                return False
            if len(_head) >= 2 and _head[0] == 0x2001 and (_head[1] == 0xdb8 or _head[1] < 0x200):
                return False
            if sum(1 for g in low6.split(":") if "." in g) != 1 or "." not in low6.rsplit(":", 1)[1]:
                return False
            if any(len(o) > 1 and o.startswith("0") for o in low6.rsplit(":", 1)[1].split(".")):
                return False
            if low6.startswith("2001::") or low6.startswith("2001:0:"):
                return False
            if _head and _head[0] == 0x100:
                return False
            if _head and _head[0] == 0x2001 and (len(_head) == 1 or _head[1] in (0, 2)):
                return False
            if _head and _head[0] == 0x2002 and len(_head) == 1:
                return False
            if len(_head) >= 2 and _head[0] == 0x2002:
                _o1, _o2 = _head[1] >> 8, _head[1] & 255
                if _o1 in (0, 10, 127) or (_o1 == 172 and 16 <= _o2 <= 31) or \
                   (_o1 == 192 and _o2 == 168) or (_o1 == 169 and _o2 == 254) or \
                   (_o1 == 100 and 64 <= _o2 <= 127) or (_o1 == 198 and _o2 in (18, 19)) or \
                   (_o1 == 192 and _o2 == 0) or (_o1 == 192 and _o2 == 2) or (_o1 == 198 and _o2 == 51) or (_o1 == 203 and _o2 == 113) or _o1 >= 224:
                    return False
            _hex = [g for g in low6.split(":") if g and "." not in g]
            if len(_hex) > 6 or any(len(g) > 4 for g in _hex):
                return False
            if "::" not in low6 and len(_hex) != 6:
                return False
            if "::" in low6 and len(_hex) > 5:
                return False
            v4 = low6.rsplit(":", 1)[1]
            parts = v4.split(".")
            if len(parts) != 4 or not all(x.isdecimal() and len(x) <= 3 and int(x) <= 255 for x in parts):
                return False
            o = [int(x) for x in parts]
            if o[0] in (0, 10, 127) or (o[0] == 172 and 16 <= o[1] <= 31) or \
               (o[0] == 192 and o[1] == 168) or (o[0] == 169 and o[1] == 254) or \
               (o[0] == 100 and 64 <= o[1] <= 127) or (o[0] == 198 and o[1] in (18, 19)) or (o[0] == 192 and o[1] == 0) or (o[0] == 192 and o[1] == 2) or (o[0] == 198 and o[1] == 51) or (o[0] == 203 and o[1] == 113) or o[0] >= 224:
                return False
        else:
            groups = [g for g in low6.split(":") if g]
            if len(groups) > 8 or any(len(g) > 4 for g in groups):
                return False
            if "::" not in low6 and len(groups) != 8:
                return False
            if "::" in low6 and len(groups) > 7:
                return False
            _vals = [int(g, 16) for g in groups]
            if "::" in low6:
                _head = [int(g, 16) for g in low6.split("::")[0].split(":") if g]
                _tail = [int(g, 16) for g in low6.split("::")[1].split(":") if g]
                _exp = _head + [0] * (8 - len(_head) - len(_tail)) + _tail
            else:
                _exp = _vals
            if len(_exp) == 8:
                if 0xfec0 <= _exp[0] <= 0xfeff:
                    return False
                _mn = (all(g == 0 for g in _exp[:5]) and _exp[5] == 0xffff) or (all(g == 0 for g in _exp[:4]) and _exp[4] == 0xffff and _exp[5] == 0) or (_exp[0] == 0x64 and _exp[1] == 0xff9b and all(g == 0 for g in _exp[2:6]))
                if not _mn and not 0x2000 <= _exp[0] <= 0x3fff:
                    return False
                if _exp[0] == 0x3fff and _exp[1] < 0x1000:
                    return False
                if _exp[0] == 0x64 and _exp[1] == 0xff9b and _exp[2] == 1:
                    return False
                if _exp[0] == 0x2001 and (_exp[1] == 0xdb8 or _exp[1] < 0x200):
                    return False
                if _exp[0] == 0x100 and _exp[1] == 0 and _exp[2] == 0 and _exp[3] == 0:
                    return False
                if _exp[0] == 0x2001 and _exp[1] in (0, 2):
                    return False
                if _exp[0] == 0x2002:
                    _o1, _o2 = _exp[1] >> 8, _exp[1] & 255
                    if _o1 in (0, 10, 127) or (_o1 == 172 and 16 <= _o2 <= 31) or \
                       (_o1 == 192 and _o2 == 168) or (_o1 == 169 and _o2 == 254) or \
                       (_o1 == 100 and 64 <= _o2 <= 127) or (_o1 == 198 and _o2 in (18, 19)) or \
                       (_o1 == 192 and _o2 == 0) or (_o1 == 192 and _o2 == 2) or (_o1 == 198 and _o2 == 51) or (_o1 == 203 and _o2 == 113) or _o1 >= 224:
                        return False
                if all(v == 0 for v in _exp):
                    return False
                if all(v == 0 for v in _exp[:7]) and _exp[7] == 1:
                    return False
                if all(v == 0 for v in _exp[:6]) or \
                   (all(v == 0 for v in _exp[:5]) and _exp[5] == 0xffff) or \
                   (all(v == 0 for v in _exp[:4]) and _exp[4] == 0xffff and _exp[5] == 0):
                    _o1, _o2 = _exp[6] >> 8, _exp[6] & 255
                    if _o1 in (0, 10, 127) or (_o1 == 172 and 16 <= _o2 <= 31) or \
                       (_o1 == 192 and _o2 == 168) or (_o1 == 169 and _o2 == 254) or \
                       (_o1 == 100 and 64 <= _o2 <= 127) or (_o1 == 198 and _o2 in (18, 19)) or (_o1 == 192 and _o2 == 0) or (_o1 == 192 and _o2 == 2) or (_o1 == 198 and _o2 == 51) or (_o1 == 203 and _o2 == 113) or (_o1 == 198 and _o2 == 51) or (_o1 == 203 and _o2 == 113) or _o1 >= 224:
                        return False
            mapped = low6.startswith("::ffff:") or low6.startswith("0:0:0:0:0:ffff:") or \
                (low6.startswith("::") and len(groups) == 2)
            if mapped and len(groups) >= 2:
                hi = int(groups[-2], 16); o1, o2 = hi >> 8, hi & 255
                if o1 in (0, 10, 127) or (o1 == 172 and 16 <= o2 <= 31) or \
                   (o1 == 192 and o2 == 168) or (o1 == 169 and o2 == 254) or \
                   (o1 == 100 and 64 <= o2 <= 127) or (o1 == 198 and o2 in (18, 19)) or (o1 == 192 and o2 == 0) or (o1 == 192 and o2 == 2) or (o1 == 198 and o2 == 51) or (o1 == 203 and o2 == 113) or o1 >= 224:
                    return False
        rest = authority[close + 1:]
        if rest and (not rest.startswith(":") or not rest[1:].isascii() or not rest[1:].isdecimal() or len(rest[1:].lstrip('0')) > 5 or not 1 <= int(rest[1:].lstrip('0') or '0') <= 65535):
            return False
    else:
        host = authority.split(":")[0]
        if host.endswith("."):
            host = host[:-1]
        _hl = host.lower()
        if _hl == "home.arpa" or _hl == "localhost" or _hl.endswith(".localhost") or _hl == "localhost.localdomain" or _hl.endswith(".localhost.localdomain") or _hl.endswith((".local", ".home.arpa", ".internal", ".onion", ".invalid", ".test", ".example", ".lan", ".home", ".corp", ".intranet", ".alt")):
            return False
        if ":" in authority and (not authority.split(":", 1)[1].isascii() or not authority.split(":", 1)[1].isdecimal() or len(authority.split(":", 1)[1].lstrip("0")) > 5 or not 1 <= int(authority.split(":", 1)[1].lstrip("0") or "0") <= 65535):
            return False
        if not host or len16(host) > 253 or "." not in host:
            return False
        labels = host.split(".")
        if any(len16(lb) > 63 for lb in labels):
            return False
        if any(not lb or lb.startswith("-") or lb.endswith("-") or
               any(not (c.isalpha() or (c.isdecimal() and c.isascii()) or c == "-") for c in lb) for lb in labels):
            return False
        if any(lb.lower().startswith("0x") for lb in labels):
            return False
        if all(lb.isdecimal() for lb in labels):
            if any(len(lb) > 1 and lb.startswith("0") for lb in labels):
                return False
            if len(labels) != 4 or any(len(lb) > 3 for lb in labels):
                return False
            octets = [int(lb) for lb in labels]
            if any(o > 255 for o in octets):
                return False
            if octets[0] in (0, 10, 127) or (octets[0] == 172 and 16 <= octets[1] <= 31) or \
               (octets[0] == 192 and octets[1] == 168) or (octets[0] == 169 and octets[1] == 254) or \
               (octets[0] == 100 and 64 <= octets[1] <= 127) or (octets[0] == 198 and octets[1] in (18, 19)) or (octets[0] == 192 and octets[1] == 0) or (octets[0] == 192 and octets[1] == 2) or (octets[0] == 198 and octets[1] == 51) or (octets[0] == 203 and octets[1] == 113) or octets[0] >= 224:
                return False
    u = url.lower().replace("\\", "/")
    return not any(m in u for m in (
        "deprecation", "placeholder", "anti_piracy", "antipiracy", "/ad/",
        "macdn.aoneroom.com/other/"))


def range_ok(url, headers=None, _depth=0):
    req = urllib.request.Request(url, headers={"Range": "bytes=0-65535", **(headers or {})})
    try:
        with guarded_open(req, timeout=30) as r:
            if r.status not in (200, 206):
                return False
            ctype = (r.headers.get("Content-Type") or "").lower()
            body = read_capped(r, 65536)
            if not body:
                return False
            if "mpegurl" in ctype or url.split("?")[0].lower().endswith(".m3u8"):
                if not body.lstrip().startswith(b"#EXTM3U"):
                    return False
                # A bumper playlist is ~23s. Master playlists carry no
                # durations: fetch more and judge segment evidence; a
                # short first window must not fail a real film either.
                if b"#EXT-X-STREAM-INF" in body and b"#EXTINF" not in body:
                    # Master playlist: judge the first variant instead
                    # of trusting the wrapper (bumper masters exist).
                    text = (body + read_capped(r, 65536)).decode("utf-8", "replace")
                    variant = next((ln.strip() for ln in text.splitlines()
                                    if ln.strip() and not ln.startswith("#")), "")
                    if not variant:
                        return False
                    _vurl = urllib.parse.urljoin(url, variant)
                    _vp, _op = urllib.parse.urlsplit(_vurl), urllib.parse.urlsplit(url)
                    _vh = headers if (_vp.scheme, _vp.hostname, _vp.port or (443 if _vp.scheme == 'https' else 80)) == (_op.scheme, _op.hostname, _op.port or (443 if _op.scheme == 'https' else 80)) else None
                    return _depth < 2 and range_ok(_vurl, _vh, _depth + 1)
                durs = [float(x) for x in re.findall(rb"#EXTINF:([0-9]+(?:\.[0-9]+)?)", body)]
                if sum(durs) > 60:
                    return True
                more = read_capped(r, 65536)
                durs += [float(x) for x in re.findall(rb"#EXTINF:([0-9]+(?:\.[0-9]+)?)", more)]
                return sum(durs) > 60
            if "dash+xml" in ctype or url.split("?")[0].lower().endswith(".mpd"):
                if b"<MPD" not in body:
                    return False
                blob = body + read_capped(r, 65536)
                m = re.search(rb'''mediaPresentationDuration\s*=\s*["']P(?:([0-9]+(?:\.[0-9]+)?)Y)?(?:([0-9]+(?:\.[0-9]+)?)M)?(?:([0-9]+(?:\.[0-9]+)?)W)?(?:([0-9]+(?:\.[0-9]+)?)D)?(?:T(?:([0-9]+(?:\.[0-9]+)?)H)?(?:([0-9]+(?:\.[0-9]+)?)M)?(?:([0-9]+(?:\.[0-9]+)?)S)?)?["']''', blob)
                if m and any(m.groups()):
                    secs = float(m.group(1) or 0) * 31536000 + float(m.group(2) or 0) * 2592000 + float(m.group(3) or 0) * 604800 + float(m.group(4) or 0) * 86400 + float(m.group(5) or 0) * 3600 + float(m.group(6) or 0) * 60 + float(m.group(7) or 0)
                    return secs > 60
                return False  # no duration evidence: bumper cannot be ruled out
            if any(t in ctype for t in ("text/html", "application/json", "text/plain", "xml")):
                return False  # error body with 200 is not media
            # A 23s bumper is tiny; a real movie file is not. When the
            # server reports the total size, require a plausible one.
            # 200 (Range ignored): Content-Length is the total size.
            if len(body) < 65536:
                return False  # EOF under 64 KB cannot be a movie file
            crange = r.headers.get("Content-Range") or ""
            if "/" in crange:
                try:
                    return int(crange.rsplit("/", 1)[1]) >= 20_000_000
                except ValueError:
                    pass
            clen = r.headers.get("Content-Length") or ""
            # Without a reported total >= 20 MB the 64 KiB head cannot
            # rule out a small bumper: require the evidence.
            return r.status == 200 and clen.isdigit() and int(clen) >= 20_000_000
    except Exception:
        return False


def data_of(root, allow_subject=True):
    # Provider dataOf() accepts "data" or "subject" for every endpoint.
    if isinstance(root, dict):
        _keys = ("subjectList","subjects","items","results","title","name","streams","resourceDetectors","dubs","detailUrl","movieItems","extCaptions","data","list","pager","seasons")
        for key in ("data", "subject"):
            val = root.get(key)
            if isinstance(val, dict) and any(k in val and (len(val[k]) > 0 if isinstance(val[k], (list, dict)) else ktrim(java_str(val[k])) not in ('', '0', 'null')) for k in _keys):
                val = dict(val)
                _subj = root.get("data") if key == "subject" else root.get("subject")
                if isinstance(_subj, dict) and _subj is not root.get(key):
                    for _k, _v in _subj.items():
                        if _k not in val or not ktrim(java_str(val[_k])) or java_str(val[_k]).replace(' ', '') in ("{}", "[]", "0", "null", "[{}]", "[[]]", "[[{}]]", '[{"subjectId":""}]', '{"url":""}') or (_k == 'cover' and not java_str(val[_k]).lower().startswith('http') and not (isinstance(val[_k], dict) and java_str(val[_k].get('url')).lower().startswith('http'))):
                            val[_k] = _v
                return val
        for key in ("subject", "data"):
            val = root.get(key)
            if isinstance(val, dict):
                val = dict(val); _o = root.get("data") if key == "subject" else root.get("subject")
                if isinstance(_o, dict):
                    for _k, _v in _o.items():
                        if _k not in val or not ktrim(java_str(val[_k])):
                            val[_k] = _v
                return val
    return {}


def web_play(sid, se, ep):
    root = request(f"/wefeed-mobile-bff/subject-api/get?subjectId={urllib.parse.quote(str(sid))}")
    detail = data_of(root) or None
    detail = detail if isinstance(detail, dict) else {}
    def _dp(o):
        v = (o or {}).get("detailUrl")
        v = java_str(v)
        seg = v.split("?")[0].split("#")[0].rstrip("/").split("/")[-1]
        return seg if ktrim(seg) and len16(seg) <= 500 else ""
    if True:
        try:
            _alt_root = request(f"/wefeed-mobile-bff/subject-api/get?subjectId={urllib.parse.quote(str(sid))}&detail=1")
            _alt = data_of(_alt_root) or None
            if isinstance(_alt, dict) and _dp(_alt):
                detail = {**detail, "detailUrl": _alt["detailUrl"]}
        except SystemExit as e:
            if "deadline" in str(e):
                raise
    # Same extraction as the provider: strip trailing slash, last segment,
    # drop any query suffix.
    dp = _dp(detail)
    check(dp, "detailPath empty after extraction")
    q = urllib.parse.urlencode({
        "subjectId": sid, "se": se, "ep": ep, "detailPath": dp, "streamSignType": 1,
        "supportCodecs[hevc]": 1, "supportCodecs[h264]": 1,
    })
    headers = {
        "User-Agent": "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Mobile Safari/537.36",
        "Origin": WEB, "Referer": f"{WEB}/movies/{urllib.parse.quote(dp)}?id={urllib.parse.quote(str(sid))}&type=/movie/detail&detailSe=&detailEp=&lang=en",
        "Accept": "application/json", "x-client-info": '{"timezone":"Asia/Calcutta"}',
        "x-request-lang": "en", "x-vip-restrict": "0", "x-no-high-risk-restrict": "0", "x-source": "",
    }
    url = f"{WEB}/wefeed-h5api-bff/subject/play?{q}"
    check_deadline("web_play")
    with _API_OPENER.open(urllib.request.Request(url, headers=headers), timeout=30) as resp:
        if resp.status != 200:
            return {}
        _raw = read_capped(resp, 8_388_609)
        root = json_loads_strict(decode_body(_raw)) if len(_raw) <= 8_388_608 and json_depth_ok(_raw) else {}
    return root if isinstance(root, dict) else {}


if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
    DEADLINE = time.monotonic() + 600
    new_identity()
    try:
        request("/wefeed-mobile-bff/tab-operating?page=1&tabId=0&version=", bootstrap=True)
    except SystemExit:
        print("WARN: bootstrap failed; provider continues tokenless")
    if not token[0]:
        print("WARN: no guest token from bootstrap; provider continues tokenless")
    _root = request(f"/wefeed-mobile-bff/subject-api/get?subjectId={SID}")
    detail = data_of(_root) or None
    detail = detail if isinstance(detail, dict) else {}
    if True:
        try:
            _alt_root = request(f"/wefeed-mobile-bff/subject-api/get?subjectId={SID}&detail=1")
        except SystemExit as e:
            if "deadline" in str(e):
                raise
            _alt_root = {}
        _alt = data_of(_alt_root) or None
        if isinstance(_alt, dict):
            _seg = java_str(_alt.get("detailUrl")).split("?")[0].split("#")[0].rstrip("/").split("/")[-1]
            if ktrim(_seg) and len16(_seg) <= 500:
                detail["detailUrl"] = _alt["detailUrl"]
            _seen_det = set(); detail["resourceDetectors"] = [d for d in dicts(detail.get("resourceDetectors")) + dicts(_alt.get("resourceDetectors")) if not ((_k := json.dumps(d, sort_keys=True)) in _seen_det or _seen_det.add(_k))]
            detail["dubs"] = dicts(detail.get("dubs")) + dicts(_alt.get("dubs"))
    check(detail, f"detail empty for SID {SID} (content rotated?)")
    # Same sources as provider detector path: resourceLink, url, and
    # downloadUrl (movie only, which SID is).
    real = []
    _scanned = 0
    for d in dicts(detail.get("resourceDetectors")):
        if _scanned >= 20000:
            break
        for r in dicts(d.get("resolutionList")):
            _scanned += 1
            if _scanned > 20000:
                break
            for key in ("resourceLink", "url"):
                if playable(r.get(key)):
                    real.append(r[key])
                    break
        if _scanned <= 20000 and playable(d.get("downloadUrl")):
            real.append(d["downloadUrl"])
    real = list(dict.fromkeys(real))[:2500]
    check(real, "no real detector links")
    check(any(range_ok(u) for u in real[:30]), "no real link streamable")
    # Regression guard: mobile CDN 429s when a Referer header is attached.
    # Control request afterwards separates that from a general rate limit.
    try:
        with guarded_open(urllib.request.Request(
                real[0], headers={"Range": "bytes=0-65535", "Referer": HOSTS[0]}), timeout=30) as _r:
            _r.read(1024)
    except urllib.error.HTTPError as e:
        if e.code == 429:
            check(any(range_ok(u) for u in real[:30]), "429 also without Referer: general rate limit, not Referer policy")
        else:
            print(f"WARN: Referer probe status {e.code} (was 429); CDN policy may have changed")
    except Exception as e:
        print(f"WARN: Referer probe failed: {type(e).__name__}: {e}")
    else:
        # Provider only gets healthier if Referer stops being rejected.
        print("WARN: Referer no longer rejected; provider header policy can be revisited")
    _play_root = request(f"/wefeed-mobile-bff/subject-api/play-info?subjectId={SID}&se=0&ep=0")
    play = data_of(_play_root) or None
    play = play if isinstance(play, dict) else {}
    streams = dicts(play.get("streams"))
    nested = dicts((play.get("data") or {}).get("streams")) if isinstance(play.get("data"), dict) else []
    streams = streams + nested
    _seen_st = set(); _uniq = []
    for st in streams:
        _ck = java_str(st.get("signCookie"))
        if len(_ck) > 4096 or any(not (ord(c) == 9 or 32 <= ord(c) <= 126) for c in _ck):
            _ck = ""
        _k = (java_str(st.get("url")), _ck if _ck.strip() else "")
        if _k in _seen_st:
            continue
        _seen_st.add(_k); _uniq.append(st)
    streams = [st for st in _uniq if playable(st.get("url"))][:30] or _uniq[:30]
    check(streams, "play-info returned no streams (schema changed?)")
    check(any(playable(st.get("url")) for st in streams),
          "play-info streams all bumper/placeholder (no playable stream)")
    _streamable = any(range_ok(st["url"], {"Cookie": java_str(st.get("signCookie"))} if java_str(st.get("signCookie")).strip() and len(java_str(st.get("signCookie"))) <= 4096 and all(ord(c) == 9 or 32 <= ord(c) <= 126 for c in java_str(st.get("signCookie"))) else None) for st in streams[:30] if playable(st.get("url")))
    if not _streamable:
        for _dub in sorted({clean_id(_d.get('subjectId')): _d for _d in dicts(detail.get('dubs')) if clean_id(_d.get('subjectId'))}.values(), key=lambda _d: _d.get("original") is not True and java_str(_d.get("original")).lower() != "true")[:7]:
            _dsid = clean_id(_dub.get("subjectId"))
            if not _dsid or _dsid == SID:
                continue
            try:
                _dp = data_of(request(f"/wefeed-mobile-bff/subject-api/play-info?subjectId={_dsid}&se=0&ep=0"))
            except SystemExit as e:
                if "deadline" in str(e):
                    raise
                continue
            _dst = [st for st in dicts(_dp.get("streams")) + dicts((_dp.get("data") or {}).get("streams") if isinstance(_dp.get("data"), dict) else None) if playable(st.get("url"))][:30]
            if any(range_ok(st["url"], {"Cookie": java_str(st.get("signCookie"))} if java_str(st.get("signCookie")).strip() and java_str(st.get("signCookie")).strip().lower() not in ("null", "undefined") and len(java_str(st.get("signCookie"))) <= 4096 and all(ord(c) == 9 or 32 <= ord(c) <= 126 for c in java_str(st.get("signCookie"))) else None) for st in _dst):
                _streamable = True; break
    check(_streamable, "play-info streams none streamable")
    if not all(isinstance(st.get("url"), str) and st["url"] for st in streams):
        print("WARN: play-info has stream(s) without url; provider ignores them")
    # Bumper/placeholder URLs must be rejected by the playable filter;
    # genuinely playable streams are fine (provider publishes them).
    markers = ("deprecation", "placeholder", "anti_piracy", "antipiracy", "/ad/",
               "macdn.aoneroom.com/other/")
    bad = [st for st in streams
           if any(m in str(st.get("url") or "").lower().replace("\\", "/") for m in markers)
           and playable(st.get("url"))]
    check(not bad, f"{len(bad)} bumper stream(s) pass playable filter")
    bumper_note = f"bumper filtered ({len(streams)} streams)"
    try:
        _res = data_of(request(f"/wefeed-mobile-bff/subject-api/resource?subjectId={SERIES_SID}&se=1&ep=1&page=1"))
        check(any((playable(_i.get("resourceLink")) or playable(_i.get("url"))) for _i in dicts(_res.get("list"))), "resource no playable link (schema changed?)")
    except SystemExit as e:
        raise SystemExit(f"FAIL: resource: {e}")
    _cap = None
    try:
        _cap = data_of(request(f"/wefeed-mobile-bff/subject-api/get-stream-captions?subjectId={SERIES_SID}&streamId="))
    except SystemExit as e:
        if "deadline" in str(e):
            raise
        print("WARN: caption endpoint failed; provider merges three endpoints")
    if _cap is not None:
        check(isinstance(_cap.get("extCaptions"), list)
              and any(isinstance(c, dict) and playable(c.get("url"))
                      for c in _cap["extCaptions"]),
              "captions extCaptions missing/empty")
    # Provider webPlay is non-fatal, but this schema check must fail
    # loudly when H5 breaks, or the regression ships unnoticed.
    try:
        web_root = web_play(SERIES_SID, 1, 1)
        _seen_w = set()
        web_streams = []
        for st in dicts((data_of(web_root) or {}).get("streams")):
            _ck = java_str(st.get("signCookie"))
            _ck = _ck if _ck.strip() and len(_ck) <= 4096 and all(ord(c) == 9 or 32 <= ord(c) <= 126 for c in _ck) else ""
            if playable(st.get("url")) and (st["url"], _ck) not in _seen_w:
                _seen_w.add((st["url"], _ck)); web_streams.append(st)
                if len(web_streams) >= 30:
                    break
    except SystemExit:
        raise
    except Exception as e:
        raise SystemExit(f"FAIL: series H5 webPlay: {type(e).__name__}: {e}")
    check(web_streams, "series H5 returned no playable stream")
    check(any(range_ok(st["url"], {"Referer": f"{WEB}/", **({"Cookie": java_str(st.get("signCookie"))} if java_str(st.get("signCookie")).strip() and len(java_str(st.get("signCookie"))) <= 4096 and all(ord(c) == 9 or 32 <= ord(c) <= 126 for c in java_str(st.get("signCookie"))) else {})}) for st in web_streams[:30]),
          "series stream not streamable with Referer")
    print(f"OK: {len(real)} movie links, series H5 streamable, {bumper_note}")
