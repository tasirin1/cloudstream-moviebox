# cloudstream-moviebox

CloudStream 3 extensions for [movie-box.co](https://movie-box.co), talking to
the same mobile BFF API as the official app (`api*.aoneroom.com`,
fallback `api.inprovider.com`, `wefeed-mobile-bff`) plus the web H5 API for series streams.

Standalone repository maintained by `tasirin1`, originally based on
[Rennvol/cloudstream-moviebox](https://github.com/Rennvol/cloudstream-moviebox),
kept for low-end Android TV / STB boxes: `minSdk 21`, so the plugins
load on Android 6 (API 23) devices where newer plugins (minSdk 26) are
rejected.

## Add to CloudStream

Settings → Extensions → Add repository → paste:

```
https://raw.githubusercontent.com/tasirin1/cloudstream-moviebox/main/repo.json
```

Then install **MovieBoxHD** (recommended) or **MovieBox** from the
Tasirin MovieBox repo. Both talk to the same backend and carry the same fixes (MovieBox is
synced from MovieBoxHD); install either one.

| Plugin | What it is |
|---|---|
| MovieBoxHD | Movies & series, home rows: trending, genre and Marvel/DC/Disney/Pixar keyword rows, dub (audio language) labels, real episode titles, recommendations |
| MovieBox | Same provider, kept as a second installable copy |

Content note: titles signalling Indian/Pakistani/etc. origin are filtered
out of the home rows and search, matching the categories this repository
ships.

## Build

Pushes to `main` (except docs, check-script, dependabot-config, checks-workflow, or .gitignore-only changes) build the
`.cs3` files in GitHub Actions and publish them to the `builds` branch
together with `plugins.json` and `repo.json`. Pull requests (except the same docs/script-only changes) and manual
runs on other branches build and verify without publishing; a manual
run on `main` publishes like a push. Actions are
pinned by commit SHA; Dependabot proposes weekly updates.

Local build (needs Android SDK with `ANDROID_HOME` set, JDK 17, Gradle 8.13):

```
gradle lint make makePluginsJson
```

Changing a provider means bumping its `version` in
`MovieBox/build.gradle.kts` / `MovieBoxHD/build.gradle.kts` — CI refuses
to publish a changed `.cs3` under the same version, because CloudStream
would never offer the update.

Live sanity checks (hit the real API, random device identity per run):

```
python3 check_movieboxhd.py          # schemas: categories, dubs, episode titles, recommendations
python3 MovieBoxHD/selfcheck_links.py  # links are real media, not the bumper clip
```

## How it works

The provider signs every request against `api*.aoneroom.com/wefeed-mobile-bff`
(fallback host `api.inprovider.com`):

- `x-client-token` = `<timestamp_ms>,<md5(reverse(timestamp_ms))>`
- `x-tr-signature` = `hmac-md5(canonical_string, key)` base64, prefixed `ts|2|`
- a guest bearer token comes back in the `x-user` response header of the first
  request and is reused for search / play-info / resource

Canonical string fields: `METHOD \n accept \n content-type \n bodyLength \n ts \n md5(first 102400 bytes of body) \n path?sorted-query`.

Note: the signing key is **double base64 encoded** — decoding once gives 40 printable
characters, the real HMAC key is the second decode (30 bytes).

The BFF soft-bans device ids that make too many requests (HTTP 406
"find no content", 401/441 for a rejected token). The provider uses a
fresh random device identity per process and rotates it once per request
on those codes, so long sessions recover without an app restart.

## Endpoints used

| Purpose | Endpoint |
|---|---|
| token bootstrap | `GET /wefeed-mobile-bff/tab-operating` |
| home rows | `GET /wefeed-mobile-bff/tab/ranking-list`, `POST /wefeed-mobile-bff/subject-api/list` (category/genre rows), `POST /wefeed-mobile-bff/subject-api/search/v2` (Marvel/DC/Disney/Pixar keyword rows) |
| search | `POST /wefeed-mobile-bff/subject-api/search/v2` |
| detail + movie files | `GET /wefeed-mobile-bff/subject-api/get` |
| seasons | `GET /wefeed-mobile-bff/subject-api/season-info` |
| episodes | `GET /wefeed-mobile-bff/subject-api/resource` |
| streams + subtitles | `GET /wefeed-mobile-bff/subject-api/play-info`, `.../get-stream-captions`, `.../get-ext-captions` |
| series streams (web H5) | `GET movie-box.co/wefeed-h5api-bff/subject/play` |
| recommendations (web H5) | `GET h5-api.aoneroom.com/wefeed-h5api-bff/subject/recommend` |

## Known limits

- Movie links come from `resourceDetectors.resolutionList` (real multi-quality files).
- Series streams come from the web H5 play endpoint, per-episode
  resources, and signed play-info streams, in that order. For some titles the API
  answers with a short promo clip unless the account is VIP — that is server side, not
  a bug in the extension. Placeholder/bumper clips are filtered out.
- Link signatures expire; they are regenerated on every request, so keep the extension
  updated if MovieBox rotates its keys.
