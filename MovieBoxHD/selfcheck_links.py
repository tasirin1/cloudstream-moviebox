"""Live check: MovieBoxHD links must be real media, not the 23s bumper.

Mirrors the provider: random device identity, host fallback, one identity
rotation on soft-ban (401/406/441), same playable-URL filter. Failures
raise SystemExit with the actual host/status, never a bare assert.
"""
import base64
import hashlib
import hmac
import json
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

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


def absorb(x_user):
    if not x_user:
        return
    try:
        t = json.loads(x_user).get("token")
    except Exception:
        return
    if t:
        token[0] = t


def request(path, body=None, bootstrap=False):
    errors = []
    for round_ in range(2):
        ban = False
        for host in HOSTS:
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
                with urllib.request.urlopen(urllib.request.Request(url, data=b, headers=headers), timeout=30) as r:
                    absorb(r.headers.get("x-user"))
                    return json.load(r)
            except urllib.error.HTTPError as e:
                absorb(e.headers.get("x-user") if e.headers else None)
                errors.append(f"{host} HTTP {e.code}")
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
    raise SystemExit(f"FAIL: all hosts failed for {path}: {'; '.join(errors)}")


def playable(url):
    # Same filter as MovieBoxHDProvider.isPlayableUrl.
    u = (url or "").lower()
    return u.startswith("http") and not any(m in u for m in (
        "deprecation", "placeholder", "anti_piracy", "antipiracy", "/ad/",
        "macdn.aoneroom.com/other/"))


def range_ok(url, headers=None):
    req = urllib.request.Request(url, headers={"Range": "bytes=0-1023", **(headers or {})})
    with urllib.request.urlopen(req, timeout=30) as r:
        if r.status == 206:
            return r.headers.get("Content-Length") == "1024"
        return r.status == 200  # CDN ignoring Range is still playable


def web_play(sid, se, ep):
    detail = request(f"/wefeed-mobile-bff/subject-api/get?subjectId={sid}")["data"]
    # Same extraction as the provider: strip trailing slash, last segment,
    # drop any query suffix.
    dp = detail["detailUrl"].rstrip("/").split("/")[-1].split("?")[0]
    check(dp, "detailPath empty after extraction")
    q = urllib.parse.urlencode({
        "subjectId": sid, "se": se, "ep": ep, "detailPath": dp, "streamSignType": 1,
        "supportCodecs[hevc]": 1, "supportCodecs[h264]": 1,
    })
    headers = {
        "User-Agent": "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Mobile Safari/537.36",
        "Origin": WEB, "Referer": f"{WEB}/movies/{dp}?id={sid}&type=/movie/detail&detailSe=&detailEp=&lang=en",
        "Accept": "application/json", "x-client-info": '{"timezone":"Asia/Calcutta"}',
        "x-request-lang": "en", "x-vip-restrict": "0", "x-no-high-risk-restrict": "0", "x-source": "",
    }
    url = f"{WEB}/wefeed-h5api-bff/subject/play?{q}"
    return json.load(urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=30))


if __name__ == "__main__":
    new_identity()
    request("/wefeed-mobile-bff/tab-operating?page=1&tabId=0&version=", bootstrap=True)
    detail = request(f"/wefeed-mobile-bff/subject-api/get?subjectId={SID}")["data"]
    real = [r["resourceLink"] for d in detail.get("resourceDetectors") or []
            for r in d.get("resolutionList") or [] if playable(r.get("resourceLink"))]
    check(real, "no real detector links")
    check(range_ok(real[0]), "real link not streamable")
    # Regression guard: mobile CDN 429s when a Referer header is attached.
    # Control request afterwards separates that from a general rate limit.
    try:
        urllib.request.urlopen(urllib.request.Request(
            real[0], headers={"Range": "bytes=0-1023", "Referer": HOSTS[0]}), timeout=30)
    except urllib.error.HTTPError as e:
        check(e.code == 429, f"unexpected Referer status: {e.code}")
        check(range_ok(real[0]), "429 also without Referer: general rate limit, not Referer policy")
    else:
        raise SystemExit("FAIL: Referer no longer rejected; recheck CDN policy")
    streams = (request(f"/wefeed-mobile-bff/subject-api/play-info?subjectId={SID}&se=0&ep=0")
               .get("data", {}).get("streams") or [])
    if streams:
        check(not playable(streams[0].get("url")), "bumper stream passes playable filter")
    web_streams = [s for s in web_play(SERIES_SID, 1, 1).get("data", {}).get("streams") or []
                   if playable(s.get("url"))]
    check(web_streams, "series H5 returned no playable stream")
    check(range_ok(web_streams[0]["url"], {"Referer": f"{WEB}/"}),
          "series stream not streamable with Referer")
    print(f"OK: {len(real)} movie links, series H5 streamable, bumper filtered")
