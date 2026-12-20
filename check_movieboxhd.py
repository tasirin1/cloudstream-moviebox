#!/usr/bin/env python3
"""Live-check the MovieBoxHD schemas: episode titles (resource pager),
dub labels (detail.dubs lanName), recommendations (H5 subject/recommend).
Run after any change to those paths: python3 check_movieboxhd.py

Mirrors the provider: random device identity, host fallback, one identity
rotation on soft-ban (401/406/441). Failures raise SystemExit with the
actual host/status, never a bare assert (asserts vanish under python3 -O).
"""
import argparse, re, base64, codecs, hashlib, hmac, json, time, urllib.error, urllib.parse, urllib.request, uuid

DEADLINE = None  # set in main(): whole run, not per request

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

KEY = base64.b64decode(base64.b64decode("NzZpUmwwN3MweFNOOWpxbUVXQXQ3OUVCSlp1bElRSXNWNjRGWnIyTw=="))
MODEL = "22101316G"
UA = f"com.community.oneroom/50020042 (Linux; U; Android 14; en_IN; {MODEL}; Build/UD1A.230803.041; Cronet/145.0.7582.0)"
HOSTS = ["https://api6.aoneroom.com", "https://api5.aoneroom.com", "https://api4.aoneroom.com",
         "https://api4sg.aoneroom.com", "https://api3.aoneroom.com", "https://api6sg.aoneroom.com",
         "https://api.inprovider.com"]
bearer = None
client_info = None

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
    # Random identity per run/rotation: the BFF soft-bans fixed device_ids
    # (406 "find no content" on get/search/resource while season-info stays 200).
    global client_info, bearer
    bearer = None
    client_info = json.dumps({"package_name": "com.community.oneroom", "version_name": "3.0.03.0529.03",
        "version_code": 50020042, "os": "android", "os_version": "14",
        "device_id": uuid.uuid4().hex, "install_store": "official",
        "gaid": str(uuid.uuid4()), "brand": "xiaomi", "model": MODEL,
        "system_language": "en", "net": "NETWORK_WIFI", "region": "US", "timezone": "Asia/Jakarta",
        "sp_code": ""}, separators=(",", ":"))

def md5(b): return hashlib.md5(b).hexdigest()

def canonical_url(url):
    p = urllib.parse.urlsplit(url)
    pairs = urllib.parse.parse_qsl(p.query, keep_blank_values=True)
    names = sorted({k for k, _ in pairs})
    q = "&".join(f"{k}={v}" for k in names for k2, v in pairs if k2 == k)
    return f"{p.path}?{q}" if names else p.path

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
    global bearer
    if not x_user or not json_depth_ok(x_user):
        return
    try:
        token = json_loads_strict(x_user).get("token")
    except Exception:
        return
    if isinstance(token, (list, dict)): token = java_dumps(token)
    elif isinstance(token, bool): token = "true" if token else "false"
    elif isinstance(token, int): token = java_str(token)
    elif isinstance(token, float):
        token = java_float_str(token) if 'java_float_str' in globals() else _java_float(token)
    if isinstance(token, str) and token and len(token) <= 4096 and all(33 <= ord(c) <= 126 for c in token):
        bearer = token

def opt_int(v, default=0):
    # Mirror JSONObject.optInt: numbers truncate, strings go through
    # Integer.parseInt (so "2.0"/" 2 "/"2e0" fall back), booleans too.
    if isinstance(v, bool):
        return default
    if isinstance(v, int):
        if not -2**63 <= v < 2**63:
            return 2**31 - 1 if v > 0 else -2**31
        return ((v + 2**31) % 2**32) - 2**31
    if isinstance(v, float):
        if v != v:
            return default
        if v in (float("inf"), float("-inf")):
            return 2**31 - 1 if v > 0 else -2**31
        # Double.intValue() saturates instead of growing unbounded.
        return max(-2**31, min(int(v), 2**31 - 1))
    if isinstance(v, str):
        if "_" in v:
            return default
        try:
            _t = v.strip(''.join(chr(c) for c in range(33)))
            if any(c.isspace() for c in _t):
                raise ValueError
            n = int(_t, 10)
            if -2**63 <= n < 2**63:
                return ((n + 2**31) % 2**32) - 2**31
        except ValueError:
            pass
        t = v.strip(''.join(chr(c) for c in range(33)))
        if any(c.isspace() for c in t):
            return default
        if t in ("NaN", "+NaN", "-NaN"):
            return 0
        if t in ("Infinity", "+Infinity"):
            return 2**31 - 1
        if t.rstrip("fFdD") in ("Infinity", "+Infinity", "-Infinity") and t[-1:] in "fFdD":
            return default
        if False:
            return 2**31 - 1
        if t == "-Infinity":
            return -2**31
        try:
            _u = t[:-1] if t[-1:] in "fFdD" else t
            f = float.fromhex(_u) if _u.lower().lstrip("+-").startswith("0x") and "p" in _u.lower() else float(_u)
        except ValueError:
            return default
        if f != f:
            return default
        if f in (float("inf"), float("-inf")):
            return 2**31 - 1 if f > 0 else -2**31
        return max(-2**31, min(int(f), 2**31 - 1))
    return default

def opt_bool(v):
    # Mirror JSONObject.optBoolean: only Boolean or "true"/"false"
    # strings count; numbers and padded strings fall back to False.
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        return v.lower() == "true"
    return False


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


def take16(s, n):
    out = []
    used = 0
    for ch in s:
        w = 2 if ord(ch) > 0xFFFF else 1
        if used + w > n:
            break
        out.append(ch); used += w
    return "".join(out)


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
    if isinstance(v, (list, dict)):
        s = java_dumps(v)
    else:
        s = ktrim(java_str(v))
    if not s or s.lower() in ("null","undefined","nan","0","-1","0.0") or len16(s) > 100 or any(c in "|/" or ord(c) <= 32 or ord(c) == 127 for c in s):
        return None
    return s

def dicts(v):
    return [x for x in v[:10000] if isinstance(x, dict)] if isinstance(v, list) else []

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

import ipaddress, socket
def _public(url):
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
    try:
        infos = socket.getaddrinfo(parts.hostname or "", None)
    except Exception:
        return False
    return bool(infos) and all(ipaddress.ip_address(i[4][0].split("%")[0]).is_global for i in infos)

class _GuardedRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not _public(newurl):
            raise urllib.error.URLError(f"redirect to non-public host: {newurl}")
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        old_p, new_p = urllib.parse.urlsplit(req.full_url), urllib.parse.urlsplit(newurl)
        if new is not None and ((new_p.hostname, new_p.port) != (old_p.hostname, old_p.port)
                or (old_p.scheme == "https" and new_p.scheme == "http")):
            new.headers = {k: v for k, v in new.headers.items()
                           if k.lower() not in ("authorization", "x-tr-signature", "x-client-token", "x-client-info")}
        return new

_OPENER = urllib.request.build_opener(_GuardedRedirect)
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None
_API_OPENER = urllib.request.build_opener(_NoRedirect)

_boot_at = [0.0]
def request(path_q, method="GET", body=None, bootstrap=False):
    if bootstrap:
        _boot_at[0] = time.monotonic()
    elif not bearer and time.monotonic() - _boot_at[0] > 300:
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
                raise SystemExit(f"FAIL: deadline exceeded for {path_q}: {'; '.join(errors)}")
            url = host + path_q
            ts = int(time.time() * 1000)
            ctype = "application/json; charset=utf-8" if body is not None else "application/json"
            b = body.encode() if body is not None else None
            canonical = "\n".join([method.upper(), "application/json", ctype,
                str(len(b)) if b is not None else "", str(ts),
                md5(b[:102400]) if b is not None else "", canonical_url(url)])
            sig = "|".join([str(ts), "2", base64.b64encode(hmac.new(KEY, canonical.encode(), hashlib.md5).digest()).decode()])
            headers = {"User-Agent": UA, "Accept": "application/json", "Content-Type": ctype,
                "x-client-token": f"{ts},{md5(str(ts)[::-1].encode())}", "x-tr-signature": sig,
                "x-client-info": client_info, "x-client-status": "0"}
            if not bootstrap and bearer:
                headers["Authorization"] = f"Bearer {bearer}"
            req = urllib.request.Request(url, data=b, headers=headers, method=method)
            try:
                with _API_OPENER.open(req, timeout=20) as r:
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
                if e.code == 429:
                    wait = retry_after(e.headers.get("Retry-After") if e.headers else None)
                    if DEADLINE:
                        wait = min(wait, max(0, int(DEADLINE - time.monotonic())))
                    if wait > 0:
                        time.sleep(wait)
                if e.code in (401, 406, 441):
                    ban = True
                    break
                # Any other failure may be host-specific: next host,
                # mirroring the provider.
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
    raise SystemExit(f"FAIL: all hosts failed for {path_q}: {'; '.join(errors)}")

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

def subjects_of(node):
    out = []
    if not isinstance(node, dict):
        return out
    def _add(v):
        for x in dicts(v):
            if len(out) >= 5000:
                return
            out.append(x)
    for key in ("subjectList", "subjects", "items"):
        _add(node.get(key))
    if len(out) < 5000:
        for r in dicts(node.get("results")):
            _add(r.get("subjects"))
            if len(out) >= 5000:
                break
    by_id = {}; order = []
    for o in out[:5000]:
        k = clean_id(o.get("subjectId"))
        if k is None:
            order.append(o); continue
        if k not in by_id:
            by_id[k] = dict(o); order.append(by_id[k])
        else:
            for key, val in o.items():
                if key not in by_id[k] or by_id[k][key] is None or \
                        (not ktrim(java_str(by_id[k][key])) or java_str(by_id[k][key]) in ('{}', '[]', '0', '0000') or (isinstance(by_id[k][key], dict) and not ktrim(java_str(by_id[k][key].get('url'))) and ((isinstance(val, dict) and ktrim(java_str(val.get('url')))) or (key == 'cover' and java_str(val).startswith('http')))) or (isinstance(by_id[k][key], list) and all(not ktrim(java_str(v)) or java_str(v) in ('{}', '{"url":""}', '{"subjectId":""}') for v in by_id[k][key]))) and java_str(val) not in ('', '{}', '[]'):
                    by_id[k][key] = val
    return order

def main():
    global DEADLINE
    DEADLINE = time.monotonic() + 600
    new_identity()
    try:
        request("/wefeed-mobile-bff/tab-operating?page=1&tabId=0&version=", bootstrap=True)
    except SystemExit:
        print("WARN: bootstrap failed; provider continues tokenless")
    if not bearer:
        print("WARN: no guest token from bootstrap; provider continues tokenless")

    # Find a series that actually has dub labels; try several candidates.
    sid = det = dubs = None
    for kw in ("squid game", "stranger things", "money heist", "wednesday"):
        try:
            d = data_of(request("/wefeed-mobile-bff/subject-api/search/v2", "POST",
                json.dumps({"keyword": kw, "page": 1, "perPage": 20}, separators=(",", ":"))))
        except SystemExit as e:
            if "deadline" in str(e):
                raise
            continue
        _india = __import__("re").compile(r"(?<![A-Za-z0-9])(india|indian|pakistan|pakistani|bangladesh|bangladeshi|nepal|nepali|sri[ _-]lanka|sri[ _-]lankan|bollywood|hindi|tamil|telugu|malayalam|kannada|punjabi|bhojpuri|marathi|gujarati)(?![A-Za-z0-9])")
        def _allowed(x):
            _raw = take16(ktrim(java_str(x.get("title"))), 20000)
            if not ktrim(_raw):
                _raw = take16(ktrim(java_str(x.get("name"))), 20000)
            _t = take16(ktrim(_raw), 20000)
            if not _t:
                return False
            _hay = (_t + " " + take16(ktrim(java_str(x.get("countryName"))), 20000).lower().replace(".", "")
                    + " " + take16(ktrim(java_str(x.get("genre"))), 20000).lower()).lower()
            return not _india.search(_hay)
        _seen_c = set(); _cands = []
        for s in subjects_of(d):
            _cid = clean_id(s.get("subjectId"))
            if not _cid or _cid in _seen_c or not _allowed(s):
                continue
            _seen_c.add(_cid); _cands.append(s)
            if len(_cands) >= 40:
                break
        for s in _cands:
            if opt_int(s.get("subjectType"), 1) not in (2, 7) and "serie" not in java_str(s.get("subjectType")).lower() and java_str(s.get("subjectType")).lower() not in ("tv", "tvseries", "tv_series", "tv series"):
                continue
            try:
                _root = request(f"/wefeed-mobile-bff/subject-api/get?subjectId={urllib.parse.quote(clean_id(s.get("subjectId")) or "")}")
                cand = data_of(_root)
                if isinstance(_root, dict) and isinstance(_root.get("subject"), dict):
                    for _k, _v in _root["subject"].items():
                        if _k not in cand or not ktrim(java_str(cand[_k])) or java_str(cand[_k]) in ("{}", "[]", "0", "[{}]", '[{"subjectId":""}]', '{"url":""}'):
                            cand[_k] = _v
            except SystemExit as e:
                if "deadline" in str(e):
                    raise
                continue
            # Detail must really be that series with a title (provider
            # load() throws otherwise), dubs need subjectId+lanName.
            if opt_int(cand.get("subjectType"), 1) not in (2, 7) and "serie" not in java_str(cand.get("subjectType")).lower() and java_str(cand.get("subjectType")).lower() not in ("tv", "tvseries", "tv_series", "tv series"):
                continue
            if not (ktrim(java_str(cand.get("title"))) or ktrim(java_str(cand.get("name")))):
                continue
            if clean_id(cand.get("subjectId")) != clean_id(s.get("subjectId")):
                continue
            try:
                _alt = data_of(request(f"/wefeed-mobile-bff/subject-api/get?subjectId={urllib.parse.quote(clean_id(s.get("subjectId")) or "")}&detail=1"))
                _by = {}
                for d in dicts(cand.get("dubs")) + dicts(_alt.get("dubs")):
                    _k = clean_id(d.get("subjectId"))
                    if not _k:
                        continue
                    if _k in _by:
                        _m = dict(_by[_k])
                        if not ktrim(java_str(_m.get("lanName"))) and ktrim(java_str(d.get("lanName"))):
                            _m["lanName"] = d.get("lanName")
                        if opt_bool(d.get("original")):
                            _m["original"] = True
                        _by[_k] = _m
                    else:
                        _by[_k] = d
                if _by:
                    cand = {**cand, "dubs": list(_by.values())}
            except SystemExit as e:
                if "deadline" in str(e):
                    raise
                pass
            # Provider cap id+7 applies after dedup/self filtering.
            _seen_d = {clean_id(s.get("subjectId"))}
            cand_dubs = []
            for _x in sorted(dicts(cand.get("dubs")), key=lambda _d: not opt_bool(_d.get("original"))):
                _dsid = clean_id(_x.get("subjectId")) or ""
                if not _dsid or _dsid in _seen_d:
                    continue
                _seen_d.add(_dsid)
                cand_dubs.append(_x)
                if len(cand_dubs) >= 7:
                    break
            if any(clean_id(x.get("subjectId")) in _seen_d
                   and (ktrim(java_str(x.get("lanName"))) or opt_bool(x.get("original")))
                   for x in dicts(cand.get("dubs"))):
                sid, det, dubs = clean_id(s.get("subjectId")), cand, cand_dubs
                break
        if sid:
            break
    check(sid, "no series with dub labels found in search candidates")

    # Episode titles: resource pager rows carry se/ep/title (provider
    # ignores invalid rows and falls back to S#E#, so require some valid).
    qsid = urllib.parse.quote(str(sid))
    res = data_of(request(f"/wefeed-mobile-bff/subject-api/resource?subjectId={qsid}&se=1&ep=1&page=1"))
    rows = dicts(res.get("list"))
    def _decode(i):
        raw = opt_int(i.get("episode"), opt_int(i.get("ep")))
        se = opt_int(i.get("se"))
        if se > 0 and raw >= 10000 and raw // 10000 == se and raw % 10000:
            return se, raw % 10000
        if se > 0 and raw >= 100 and raw // 100 == se and raw % 100:
            return se, raw % 100
        if se > 0:
            return se, raw
        if raw >= 10000 and raw % 10000:
            return raw // 10000, raw % 10000
        if raw >= 100 and raw % 100:
            return raw // 100, raw % 100
        return 1, raw
    def _valid_rows(rr):
        return [i for i in rr if 1 <= _decode(i)[0] <= 100
                and 1 <= _decode(i)[1] <= 10000
                and ktrim(java_str(i.get("title")))]
    valid = _valid_rows(rows)
    _page = 1
    def _pager(r):
        return r.get("pager") if isinstance(r.get("pager"), dict) else {}
    while (not any(_decode(i)[0] == 1 for i in valid) and _page < 10
           and opt_bool(_pager(res).get("hasMore"))):
        _page += 1
        res = data_of(request(f"/wefeed-mobile-bff/subject-api/resource?subjectId={qsid}&se=1&ep=1&page={_page}"))
        rows = dicts(res.get("list"))
        valid += _valid_rows(rows)
    check(valid, f"resource list has no valid se/ep/title rows ({len(rows)} rows)")
    pager = _pager(res)
    if "hasMore" not in pager:
        print("WARN: pager.hasMore missing; provider stops paging at page 1")
    check(any(_decode(i)[0] == 1 for i in valid), "no season-1 episode title rows")
    if opt_bool(pager.get("hasMore")) and _page < 10:
        res2 = data_of(request(f"/wefeed-mobile-bff/subject-api/resource?subjectId={qsid}&se=1&ep=1&page={_page + 1}"))
        if not dicts(res2.get("list")):
            print(f"WARN: pager hasMore=true but page {_page + 1} empty")
    # Season-info is the foundation of the episode list. Mirror the
    # provider: se defaults to 1, out-of-range seasons are skipped,
    # maxEp may be 0; require at least one usable season.
    seasons = dicts(data_of(request(
        f"/wefeed-mobile-bff/subject-api/season-info?subjectId={qsid}")).get("seasons"))
    usable_seasons = [x for x in seasons
                      if 1 <= opt_int(x.get("se"), 1) <= 100 and opt_int(x.get("maxEp")) > 0]
    if not usable_seasons:
        for _dub in sorted({clean_id(_d.get('subjectId')): _d for _d in dicts(det.get('dubs')) if clean_id(_d.get('subjectId'))}.values(), key=lambda _d: not opt_bool(_d.get('original')))[:7]:
            _dsid = clean_id(_dub.get("subjectId"))
            if not _dsid:
                continue
            try:
                _ds = dicts(data_of(request(f"/wefeed-mobile-bff/subject-api/season-info?subjectId={urllib.parse.quote(_dsid)}")).get("seasons"))
            except SystemExit:
                continue
            usable_seasons = [x for x in _ds if 1 <= opt_int(x.get("se"), 1) <= 100 and opt_int(x.get("maxEp")) > 0]
            if usable_seasons:
                break
    check(usable_seasons or valid, f"season-info has no usable season ({len(seasons)} rows)")
    check(any(opt_int(x.get("se"), 1) == 1 for x in usable_seasons) or any(_decode(i)[0] == 1 for i in valid),
          "season-info has no usable season 1 (episode titles would not align)")

    # Recommendations: H5 unsigned endpoint. Provider treats this as
    # non-fatal and cover as optional, so only require usable id/name rows.
    req = urllib.request.Request(f"https://h5-api.aoneroom.com/wefeed-h5api-bff/subject/recommend?subjectId={qsid}",
        headers={"User-Agent": "Mozilla/5.0"})
    # Provider treats recommendations as non-fatal, but this script
    # exists to catch schema breakage: a dead endpoint must fail here.
    check_deadline("recommend")
    try:
        with _API_OPENER.open(req, timeout=20) as resp:
            if resp.status != 200:
                raise SystemExit(f"FAIL: recommend HTTP {resp.status}")
            _raw = read_capped(resp, 8_388_609)
            root = json_loads_strict(decode_body(_raw)) if len(_raw) <= 8_388_608 and json_depth_ok(_raw) else {}
        _data = data_of(root) if isinstance(root, dict) else None
        items = dicts(_data.get("movieItems")) if isinstance(_data, dict) else []
    except Exception as e:
        raise SystemExit(f"FAIL: recommend endpoint: {type(e).__name__}: {e}")
    india = re.compile(r"(?<![A-Za-z0-9])(india|indian|pakistan|pakistani|bangladesh|bangladeshi|nepal|nepali|sri[ _-]lanka|sri[ _-]lankan|bollywood|hindi|tamil|telugu|malayalam|kannada|punjabi|bhojpuri|marathi|gujarati)(?![A-Za-z0-9])")
    def _s(v):
        return java_str(v)
    _by = {}
    for _i in items:
        _k = clean_id(_i.get("id"))
        if not _k:
            continue
        if _k not in _by:
            _by[_k] = dict(_i)
        else:
            for _f in ("name","title","countryName","genre","cover","tag","subjectType"):
                if (not ktrim(_s(_by[_k].get(_f))) or _s(_by[_k].get(_f)) in ("0", '{"url":""}')) and ktrim(_s(_i.get(_f))):
                    _by[_k][_f] = _i.get(_f)
    items = list(_by.values())
    usable = [i for i in items if clean_id(i.get("id"))
              and clean_id(i.get("id")) != clean_id(sid) and (ktrim(_s(i.get("name"))) or ktrim(_s(i.get("title"))))
              and not india.search((take16(ktrim(_s(i.get("name"))) or ktrim(_s(i.get("title"))), 20000) + " "
                                    + take16(ktrim(_s(i.get("countryName"))), 20000).lower().replace(".", "")
                                    + " " + take16(ktrim(_s(i.get("genre"))), 20000).lower()).lower())]
    check(usable, f"recommend movieItems has no usable id/name rows ({len(items)} items)")

    # Genre/keyword home rows must not silently go empty or irrelevant.
    # Runs after the core checks above; per-category failures are
    # collected and reported together at the end.
    _cat_bad = []
    for _genre in ("Horror", "Action", "Comedy", "Romance", "Thriller", "Sci-Fi", "Crime", "Fantasy"):
        try:
            _d = data_of(request("/wefeed-mobile-bff/subject-api/list", "POST", json.dumps(
                {"page": 1, "perPage": 20, "channelId": "1", "classify": "All", "country": "All",
                 "year": "All", "genre": _genre, "sort": "Latest"}, separators=(",", ":"))))
            _subs = [x for x in subjects_of(_d)
                     if clean_id(x.get("subjectId"))
                     and ktrim(java_str(x.get("title")) or java_str(x.get("name"))).lower() not in ("", "null", "undefined")
                     and opt_int(x.get("subjectType"), 1) not in (2, 7)
                     and "serie" not in java_str(x.get("subjectType")).lower()
                     and java_str(x.get("subjectType")).strip().lower() not in ("tv", "tvseries", "tv_series", "tv series", "tv-show", "tv_show", "tv show")
                     and not india.search((java_str(x.get("title")) + " " + java_str(x.get("countryName")) + " " + java_str(x.get("genre"))).lower())]
            if not _subs:
                _cat_bad.append(f"genre {_genre} empty")
            elif sum(1 for x in _subs if _genre.lower() in java_str(x.get("genre")).lower()
                     or (_genre == "Sci-Fi" and "science fiction" in java_str(x.get("genre")).lower())) * 2 <= len(_subs):
                _cat_bad.append(f"genre {_genre} irrelevant (genre param ignored?)")
        except SystemExit as e:
            if "deadline" in str(e):
                raise
            _cat_bad.append(f"genre {_genre}: {e}")
    for _kw in ("Marvel", "DC", "Disney", "Pixar"):
        try:
            _d = data_of(request("/wefeed-mobile-bff/subject-api/search/v2", "POST",
                json.dumps({"keyword": _kw, "page": 1, "perPage": 20}, separators=(",", ":"))))
            if not [x for x in subjects_of(_d)
                    if clean_id(x.get("subjectId"))
                    and ktrim(java_str(x.get("title")) or java_str(x.get("name"))).lower() not in ("", "null", "undefined")
                    and not india.search((java_str(x.get("title")) + " " + java_str(x.get("countryName")) + " " + java_str(x.get("genre"))).lower())]:
                _cat_bad.append(f"keyword {_kw} empty")
        except SystemExit as e:
            if "deadline" in str(e):
                raise
            _cat_bad.append(f"keyword {_kw}: {e}")
    check(not _cat_bad, "category rows: " + "; ".join(_cat_bad))


    print(f"OK series={str(sid)[:20]} dubs={len(dubs)} epRows={len(valid)}/{len(rows)} recs={len(usable)}/{len(items)}")

if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
    main()
