#!/usr/bin/env python3
"""Live-check the MovieBoxHD schemas: episode titles (resource pager),
dub labels (detail.dubs lanName), recommendations (H5 subject/recommend).
Run after any change to those paths: python3 check_movieboxhd.py

Mirrors the provider: random device identity, host fallback, one identity
rotation on soft-ban (401/406/441). Failures raise SystemExit with the
actual host/status, never a bare assert (asserts vanish under python3 -O).
"""
import argparse, base64, hashlib, hmac, json, sys, time, urllib.error, urllib.parse, urllib.request, uuid

DEADLINE = time.time() + 600  # whole run, not per request

KEY = base64.b64decode(base64.b64decode("NzZpUmwwN3MweFNOOWpxbUVXQXQ3OUVCSlp1bElRSXNWNjRGWnIyTw=="))
MODEL = "22101316G"
UA = f"com.community.oneroom/50020042 (Linux; U; Android 14; en_IN; {MODEL}; Build/UD1A.230803.041; Cronet/145.0.7582.0)"
HOSTS = ["https://api6.aoneroom.com", "https://api5.aoneroom.com", "https://api4.aoneroom.com",
         "https://api4sg.aoneroom.com", "https://api3.aoneroom.com", "https://api6sg.aoneroom.com",
         "https://api.inprovider.com"]
bearer = None
client_info = None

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

def absorb(x_user):
    global bearer
    if not x_user:
        return
    try:
        token = json.loads(x_user).get("token")
    except Exception:
        return
    if isinstance(token, str) and token.strip():
        bearer = token.strip()

def opt_int(v, default=0):
    # Mirror JSONObject.optInt: tolerate numeric strings, reject junk.
    try:
        return int(float(v)) if isinstance(v, str) else int(v)
    except (TypeError, ValueError):
        return default

def opt_bool(v):
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        return v.strip().lower() == "true"
    return bool(v)

def dicts(v):
    return [x for x in v if isinstance(x, dict)] if isinstance(v, list) else []

def request(path_q, method="GET", body=None, bootstrap=False):
    errors = []
    for round_ in range(2):
        ban = False
        for host in HOSTS:
            if time.time() > DEADLINE:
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
                with urllib.request.urlopen(req, timeout=20) as r:
                    absorb(r.headers.get("x-user"))
                    return json.loads(r.read())
            except urllib.error.HTTPError as e:
                absorb(e.headers.get("x-user") if e.headers else None)
                errors.append(f"{host} HTTP {e.code}")
                if e.code == 429:
                    wait = min(opt_int(e.headers.get("Retry-After") if e.headers else 0), 30)
                    if wait > 0:
                        time.sleep(wait)
                if e.code in (401, 406, 441):
                    ban = True
                    break
                if e.code not in (403, 407, 429, 500, 502, 503, 504):
                    break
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

def data_of(root):
    # Provider dataOf() reads only "data"; load() also accepts "subject".
    if isinstance(root, dict):
        return root.get("data") or root.get("subject") or {}
    return {}

def subjects_of(node):
    out = []
    if not isinstance(node, dict):
        return out
    for key in ("subjectList", "subjects", "items"):
        out += dicts(node.get(key))
    for r in dicts(node.get("results")):
        out += dicts(r.get("subjects"))
    seen, dedup = set(), []
    for x in out:
        k = x.get("subjectId") or x.get("title")
        if k not in seen:
            seen.add(k); dedup.append(x)
    return dedup

def main():
    new_identity()
    request("/wefeed-mobile-bff/tab-operating?page=1&tabId=0&version=", bootstrap=True)
    check(bearer, "no guest token from bootstrap")

    # Find a series that actually has dub labels; try several candidates.
    sid = det = dubs = None
    for kw in ("squid game", "stranger things", "money heist", "wednesday"):
        d = data_of(request("/wefeed-mobile-bff/subject-api/search/v2", "POST",
            json.dumps({"keyword": kw, "page": 1, "perPage": 10}, separators=(",", ":"))))
        for s in subjects_of(d):
            if opt_int(s.get("subjectType"), 1) not in (2, 7) or not s.get("subjectId"):
                continue
            cand = data_of(request(f"/wefeed-mobile-bff/subject-api/get?subjectId={urllib.parse.quote(str(s['subjectId']))}"))
            # Detail must really be that series with a title (provider
            # load() throws otherwise), dubs need subjectId+lanName.
            if opt_int(cand.get("subjectType"), 1) not in (2, 7):
                continue
            if not str(cand.get("title") or cand.get("name") or "").strip():
                continue
            cand_dubs = dicts(cand.get("dubs"))
            if any(x.get("subjectId") and str(x.get("lanName") or "").strip()
                   and not opt_bool(x.get("original")) for x in cand_dubs):
                sid, det, dubs = s["subjectId"], cand, cand_dubs
                break
        if sid:
            break
    check(sid, "no series with dub labels found in search candidates")

    # Episode titles: resource pager rows carry se/ep/title (provider
    # ignores invalid rows and falls back to S#E#, so require some valid).
    qsid = urllib.parse.quote(str(sid))
    res = data_of(request(f"/wefeed-mobile-bff/subject-api/resource?subjectId={qsid}&se=1&ep=1&page=1"))
    rows = dicts(res.get("list"))
    valid = [i for i in rows if opt_int(i.get("se")) > 0 and opt_int(i.get("ep")) > 0
             and str(i.get("title") or "").strip()]
    check(valid, f"resource list has no valid se/ep/title rows ({len(rows)} rows)")
    pager = res.get("pager") if isinstance(res.get("pager"), dict) else {}
    # Provider stops paging when hasMore is absent; schema must carry it.
    check(isinstance(pager.get("hasMore"), bool), "pager.hasMore missing/not bool")
    # Season-info is the foundation of the episode list: check its shape.
    seasons = dicts(data_of(request(
        f"/wefeed-mobile-bff/subject-api/season-info?subjectId={qsid}")).get("seasons"))
    check(seasons and all(1 <= opt_int(x.get("se")) <= 100 and opt_int(x.get("maxEp")) > 0
                          for x in seasons),
          f"season-info seasons malformed ({len(seasons)} rows)")

    # Recommendations: H5 unsigned endpoint. Provider treats this as
    # non-fatal and cover as optional, so only require usable id/name rows.
    req = urllib.request.Request(f"https://h5-api.aoneroom.com/wefeed-h5api-bff/subject/recommend?subjectId={qsid}",
        headers={"User-Agent": "Mozilla/5.0"})
    # Provider treats recommendations as non-fatal: warn, do not fail.
    try:
        root = json.loads(urllib.request.urlopen(req, timeout=20).read())
        items = dicts((root.get("data") or {}).get("movieItems")) if isinstance(root, dict) else []
    except Exception as e:
        print(f"WARN: recommend endpoint down ({type(e).__name__}: {e}); provider returns empty list")
        items = []
    usable = [i for i in items if str(i.get("id") or "").strip()
              and str(i.get("id")) != str(sid) and str(i.get("name") or "").strip()]
    if items:
        check(usable, f"recommend movieItems has no usable id/name rows ({len(items)} items)")

    print(f"OK series={str(sid)[:20]} dubs={len(dubs)} epRows={len(valid)}/{len(rows)} recs={len(usable)}/{len(items)}")

if __name__ == "__main__":
    argparse.ArgumentParser(description=__doc__).parse_args()
    main()
