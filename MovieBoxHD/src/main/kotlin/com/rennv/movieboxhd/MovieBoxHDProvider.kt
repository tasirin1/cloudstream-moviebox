package com.rennv.movieboxhd

import android.net.Uri
import android.util.Base64
import com.lagradost.cloudstream3.Actor
import com.lagradost.cloudstream3.ActorData
import com.lagradost.cloudstream3.Episode
import com.lagradost.cloudstream3.HomePageList
import com.lagradost.cloudstream3.HomePageResponse
import com.lagradost.cloudstream3.LoadResponse
import com.lagradost.cloudstream3.MainAPI
import com.lagradost.cloudstream3.MainPageRequest
import com.lagradost.cloudstream3.Score
import com.lagradost.cloudstream3.SearchResponse
import com.lagradost.cloudstream3.SearchResponseList
import com.lagradost.cloudstream3.SubtitleFile
import com.lagradost.cloudstream3.TvType
import com.lagradost.cloudstream3.app
import com.lagradost.cloudstream3.mainPageOf
import com.lagradost.cloudstream3.newEpisode
import com.lagradost.cloudstream3.newHomePageResponse
import com.lagradost.cloudstream3.newMovieLoadResponse
import com.lagradost.cloudstream3.newMovieSearchResponse
import com.lagradost.cloudstream3.newSubtitleFile
import com.lagradost.cloudstream3.newTvSeriesLoadResponse
import com.lagradost.cloudstream3.newTvSeriesSearchResponse
import com.lagradost.cloudstream3.toNewSearchResponseList
import com.lagradost.cloudstream3.utils.ExtractorLink
import com.lagradost.cloudstream3.utils.ExtractorLinkType
import com.lagradost.cloudstream3.utils.INFER_TYPE
import com.lagradost.cloudstream3.utils.Qualities
import com.lagradost.cloudstream3.utils.newExtractorLink
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest
import java.util.Locale
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * MovieBox (moviebox.ph) provider.
 *
 * Talks to the mobile BFF (wefeed-mobile-bff) which every request signs:
 *  - x-client-token : "<ms>,<md5(reversed ms)>"
 *  - x-tr-signature : "<ms>|2|<base64 hmac-md5(canonical)>"
 *  - x-client-info  : device fingerprint json
 * An anonymous bearer token comes back in the `x-user` response header and is
 * required by search / play-info / resource.
 */
class MovieBoxHDProvider : MainAPI() {

    companion object {
        private const val WEB_HOST = "https://movie-box.co"
        private val HOSTS = listOf(
            "https://api6.aoneroom.com",
            "https://api5.aoneroom.com",
            "https://api4.aoneroom.com",
            "https://api4sg.aoneroom.com",
            "https://api3.aoneroom.com",
            "https://api6sg.aoneroom.com",
            "https://api.inprovider.com",
        )

        // The signing key is base64 of another base64 string. One decode gives
        // 40 printable chars, the real HMAC key is the second decode (30 bytes).
        private const val KEY_DEFAULT_B64 = "NzZpUmwwN3MweFNOOWpxbUVXQXQ3OUVCSlp1bElRSXNWNjRGWnIyTw=="

        private const val MODEL = "22101316G"
        private const val UA =
            "com.community.oneroom/50020042 (Linux; U; Android 14; en_IN; $MODEL; " +
                "Build/UD1A.230803.041; Cronet/145.0.7582.0)"

        // The BFF soft-bans device_ids that make too many requests (406 "find no
        // content"). Fresh identity per process, plus one rotation per request on
        // 406/441, keeps long sessions alive without an app restart.
        @Volatile private var clientInfo: String = newClientInfo()

        private fun newClientInfo(): String {
            val deviceId = (1..32).map { "0123456789abcdef".random() }.joinToString("")
            return JSONObject()
                .put("package_name", "com.community.oneroom")
                .put("version_name", "3.0.03.0529.03")
                .put("version_code", 50020042)
                .put("os", "android")
                .put("os_version", "14")
                .put("device_id", deviceId)
                .put("install_store", "official")
                .put("gaid", java.util.UUID.randomUUID().toString())
                .put("brand", "xiaomi")
                .put("model", MODEL)
                .put("system_language", "en")
                .put("net", "NETWORK_WIFI")
                .put("region", "US")
                .put("timezone", "Asia/Jakarta")
                .put("sp_code", "")
                .toString()
        }

        @Volatile
        private var bearer: String? = null

        // identityGen binds every token to the identity that earned it:
        // a late response from a rotated-away identity must not install
        // its token on the new one. tokenMutex dedups bootstraps.
        private val identityLock = Any()
        private val tokenMutex = Mutex()
        @Volatile private var bootstrapTriedGen = -1
        @Volatile private var bootstrapTriedAt = 0L
        @Volatile private var bootstrapFailedAt = 0L
        @Volatile private var bootstrapFailedGen = -1
        @Volatile private var bootstrapRoundGen = -1
        @Volatile private var identityGen = 0
        @Volatile private var bearerGen = -1

        /** Rotate only if nobody else already did for this generation. */
        private fun rotateIdentityIf(gen: Int) {
            synchronized(identityLock) {
                if (identityGen != gen) return
                identityGen++
                clientInfo = newClientInfo()
                bearer = null
                bearerGen = -1
            }
        }
    }

    // Cap JSON bodies: a broken/compromised host must not OOM the STB.
    private fun okhttp3.ResponseBody?.stringCapped(maxBytes: Long = 8_388_608): String {
        val body = this ?: return ""
        try {
            val source = body.source()
            source.request(maxBytes + 1)
            if (source.buffer.size > maxBytes)
                throw IllegalStateException("response body too large")
            return body.string()
        } catch (e: Exception) {
            body.close()
            throw e
        }
    }

    override var name = "MovieBoxHD"
    override var mainUrl = HOSTS[0]
    override var lang = "id"
    override val hasMainPage = true
    override val supportedTypes = setOf(TvType.Movie, TvType.TvSeries)
    // BFF soft-bans parallel bursts; rows one after another instead.
    override var sequentialMainPage = true
    // Links need Referer/Cookie headers a Chromecast cannot send.
    override val hasChromecastSupport = false
    // mainUrl is never used for requests (HOSTS/WEB_HOST are fixed),
    // so the clone-site override would only mislead.
    override var canBeOverridden = false

    override val mainPage = mainPageOf(
        "ranking:4809349160627587984" to "Trending",
        "list:1" to "Movies",
        "list:2" to "Series",
        "ranking:4380734070238626200" to "K-Drama",
        "ranking:5283462032510044280" to "Indo Drama",
        "ranking:8624142774394406504" to "C-Drama",
        "ranking:8617025562613270856" to "Anime",
        "ranking:5307082080063488480" to "Western",
        "ranking:5243634416492162328" to "Thai-Drama",
        "ranking:5692654647810388816" to "J-Drama",
        "ranking:5166486432344441960" to "Malay Drama",
    )

    // ---------------------------------------------------------------- signing

    private fun md5Hex(input: ByteArray): String =
        MessageDigest.getInstance("MD5").digest(input).joinToString("") { "%02x".format(Locale.ROOT, it) }

    private fun base64Bytes(value: String): ByteArray =
        Base64.decode(value, Base64.DEFAULT)

    private fun xClientToken(ts: Long): String =
        "$ts," + md5Hex(ts.toString().reversed().toByteArray(Charsets.UTF_8))

    private fun canonicalUrl(url: String): String {
        val uri = Uri.parse(url)
        val path = uri.path ?: ""
        val names = uri.queryParameterNames
        if (names.isEmpty()) return path
        val query = names.sorted().joinToString("&") { key ->
            uri.getQueryParameters(key).joinToString("&") { value -> "$key=$value" }
        }
        return "$path?$query"
    }

    private fun canonicalString(
        method: String,
        accept: String,
        contentType: String,
        url: String,
        body: String?,
        ts: Long,
    ): String {
        val bytes = body?.toByteArray(Charsets.UTF_8)
        val bodyHash = if (bytes != null) md5Hex(bytes.copyOfRange(0, minOf(bytes.size, 102400))) else ""
        val bodyLength = bytes?.size?.toString() ?: ""
        return listOf(
            method.uppercase(Locale.ROOT), accept, contentType, bodyLength,
            ts.toString(), bodyHash, canonicalUrl(url),
        ).joinToString("\n")
    }

    private fun xTrSignature(
        method: String,
        accept: String,
        contentType: String,
        url: String,
        body: String?,
        ts: Long,
    ): String {
        val canonical = canonicalString(method, accept, contentType, url, body, ts)
        val mac = Mac.getInstance("HmacMD5")
        mac.init(SecretKeySpec(base64Bytes(String(base64Bytes(KEY_DEFAULT_B64), Charsets.UTF_8)), "HmacMD5"))
        val sig = Base64.encodeToString(mac.doFinal(canonical.toByteArray(Charsets.UTF_8)), Base64.NO_WRAP)
        return "$ts|2|$sig"
    }

    // ---------------------------------------------------------------- request

    private suspend fun request(
        pathWithQuery: String,
        method: String = "GET",
        body: String? = null,
        bootstrap: Boolean = false,
    ): JSONObject {
        val accept = "application/json"
        val contentType = if (body != null) "application/json; charset=utf-8" else "application/json"
        var lastError: String? = null

        // ponytail: one identity rotation per call; if the fresh id is banned too, surface the error.
        for (round in 0..1) {
            var banHit = false
            // Bootstrap is a helper, not a gate: if tab-operating dies,
            // still try the real endpoint (it may hand out x-user too).
            if (!bootstrap) {
                try {
                    currentToken()
                } catch (e: CancellationException) {
                    throw e
                } catch (_: Exception) {
                }
            }
            // Atomic snapshot: gen/info/token are read under the same
            // lock rotation writes under, and the token is only used
            // when it was earned by this exact identity generation.
            val (gen, info) = synchronized(identityLock) {
                if (bootstrap) bootstrapRoundGen = identityGen
                identityGen to clientInfo
            }
            for (host in HOSTS) {
                // Re-read per host: an earlier host's error response may
                // have just handed us a valid token via x-user.
                val authToken = synchronized(identityLock) {
                    if (!bootstrap && bearerGen == gen) bearer else null
                }
                val url = host + pathWithQuery
                val ts = System.currentTimeMillis()
                val headers = mutableMapOf(
                    "User-Agent" to UA,
                    "Accept" to accept,
                    "Content-Type" to contentType,
                    "Connection" to "keep-alive",
                    "x-client-token" to xClientToken(ts),
                    "x-tr-signature" to xTrSignature(method, accept, contentType, url, body, ts),
                    "x-client-info" to info,
                    "x-client-status" to "0",
                )
                authToken?.let { headers["Authorization"] = "Bearer $it" }

                val response = try {
                    if (method == "POST") {
                        app.post(url, headers = headers, allowRedirects = false, requestBody = (body ?: "").toRequestBody(contentType.toMediaType()))
                    } else {
                        app.get(url, headers = headers, allowRedirects = false)
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    lastError = e.message
                    continue
                }

                response.headers["x-user"]?.let { absorbToken(it, gen) }

                if (response.code == 200) {
                    // A 200 with a non-JSON body (WAF/challenge page) is a
                    // host failure, not data: try the next host.
                    val parsed = try {
                        val bodyText = response.body.stringCapped().ifBlank { if (bootstrap) "{}" else throw IllegalStateException("empty body") }
                        if (!jsonDepthOk(bodyText)) throw IllegalStateException("json too deep")
                        JSONObject(bodyText)
                    } catch (_: Exception) {
                        null
                    } catch (_: StackOverflowError) {
                        null
                    }
                    if (parsed != null) return parsed
                    lastError = "HTTP 200 with non-JSON body from $host"
                    continue
                }
                val errBody = try {
                    // Read at most 200 bytes: error pages can be huge.
                    val buf = ByteArray(200)
                    val n = response.body?.byteStream()?.use { it.read(buf) } ?: 0
                    if (n > 0) String(buf, 0, n, Charsets.UTF_8) else ""
                } catch (_: Exception) {
                    ""
                }
                lastError = "HTTP ${response.code}: $errBody"
                // 406 = device soft-ban, 401/441 = token rejected: rotate and retry once.
                if (response.code in listOf(401, 406, 441)) { banHit = true; break }
                // Any other failure may be host-specific (regional 404,
                // lagging replica): fall through to the next host.
            }
            if (round == 0 && banHit) {
                // Also when this call IS the bootstrap: rotate and retry the
                // same path with the fresh identity instead of giving up.
                rotateIdentityIf(gen)
                // Bootstrap the fresh identity through the shared mutex
                // path; parallel banned calls share one bootstrap instead
                // of stampeding rotations that cancel each other out.
                if (!bootstrap) {
                    try {
                        currentToken()
                    } catch (e: CancellationException) {
                        throw e
                    } catch (_: Exception) {
                    }
                }
                continue
            }
            break
        }
        throw Exception("MovieBoxHD permintaan gagal: $lastError")
    }

    private fun absorbToken(xUser: String, gen: Int) {
        if (!jsonDepthOk(xUser)) return
        try {
            // Reject poison tokens (control chars / absurd length would
            // make OkHttp refuse every later Authorization header).
            JSONObject(xUser).optString("token")
                .takeIf { it.isNotBlank() && !it.let { v -> v.equals("null", true) || v.equals("undefined", true) } && it.length <= 4096 && it.all { c -> c.code in 33..126 } }
                ?.let { token ->
                synchronized(identityLock) {
                    if (identityGen == gen) {
                        bearer = token
                        bearerGen = gen
                    }
                }
            }
        } catch (_: Exception) {
        } catch (_: StackOverflowError) {
        }
    }

    private suspend fun currentToken(): String? {
        synchronized(identityLock) {
            if (bearerGen == identityGen) bearer?.let { return it }
        }
        // One bootstrap at a time: parallel main-page rows share the result
        // instead of stampeding the BFF and tripping the soft-ban.
        return tokenMutex.withLock {
            synchronized(identityLock) {
                if (bearerGen == identityGen) bearer?.let { return@withLock it }
            }
            // A bootstrap that succeeds without a token must not be
            // retried by every parallel caller in turn (stampede); a
            // failed/cancelled one must be retryable later.
            if (bootstrapTriedGen == identityGen &&
                System.currentTimeMillis() - bootstrapTriedAt < 300_000) return@withLock null
            // A failed bootstrap must not repeat before every request:
            // cool down per generation, identity rotation resets it.
            if (bootstrapFailedGen == identityGen &&
                System.currentTimeMillis() - bootstrapFailedAt < 300_000) return@withLock null
            val gen = identityGen
            try {
                request("/wefeed-mobile-bff/tab-operating?page=1&tabId=0&version=", bootstrap = true)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                bootstrapFailedGen = maxOf(gen, bootstrapRoundGen).takeIf { it == identityGen } ?: gen
                bootstrapFailedAt = System.currentTimeMillis()
                throw e
            }
            bootstrapTriedGen = maxOf(gen, bootstrapRoundGen).takeIf { it == identityGen } ?: gen
            bootstrapTriedAt = System.currentTimeMillis()
            synchronized(identityLock) {
                if (bearerGen == identityGen) bearer else null
            }
        }
    }

    private fun qualityOf(raw: String): Int =
        raw.trim().take(20000).replace("-", "").replace("_", "").trim('[', ']').replace(Regex("\\s*[xX×*]\\s*"), "x").split(',', ';', '|', ' ', '/').mapNotNull { tok ->
            val t = tok.trim().lowercase(Locale.ROOT)
            when {
                t.startsWith("4k") || t.startsWith("uhd") -> Regex("^(?:uhd|4k)([2-9]\\d{2}|\\d{4})").find(t)?.groupValues?.get(1)?.toIntOrNull() ?: 2160
                t.startsWith("8k") -> Regex("^8k([2-9]\\d{2}|\\d{4})").find(t)?.groupValues?.get(1)?.toIntOrNull() ?: 4320
                t.startsWith("2k") || t.startsWith("qhd") || t.startsWith("wqhd") -> Regex("^(?:2k|qhd|wqhd)([2-9]\\d{2}|\\d{4})").find(t)?.groupValues?.get(1)?.toIntOrNull() ?: 1440
                t.startsWith("fhd") || t.startsWith("fullhd") -> Regex("^(?:fhd|fullhd)([2-9]\\d{2}|\\d{4})").find(t)?.groupValues?.get(1)?.toIntOrNull() ?: 1080
                t.startsWith("hd") && !t.startsWith("hdr") -> Regex("^(?:hd|sd)([2-9]\\d{2}|\\d{4})").find(t)?.groupValues?.get(1)?.toIntOrNull() ?: 720
                t.startsWith("sd") && !t.startsWith("sdr") -> Regex("^(?:hd|sd)([2-9]\\d{2}|\\d{4})").find(t)?.groupValues?.get(1)?.toIntOrNull() ?: 480
                else -> Regex("(\\d{2,4})(?:[pi]|hd|fhd|uhd|sd)").find(t)?.groupValues?.get(1)?.toIntOrNull()
                    ?: t.split("x").mapNotNull { it.toIntOrNull() }.takeIf { it.size == 2 }?.minOrNull()
                    ?: t.toIntOrNull()
            }?.takeIf { it in 1..4320 }
        }.maxOrNull() ?: 0

    private fun pickData(root: JSONObject): JSONObject? {
        val usableKeys = listOf("subjectList", "subjects", "items", "results", "title", "name", "streams", "resourceDetectors", "dubs", "detailUrl", "movieItems", "extCaptions", "data", "list", "pager", "seasons")
        val picked = root.optJSONObject("data")?.takeIf { d -> usableKeys.any { d.has(it) && d.optString(it).isNotBlank() && d.optString(it) !in listOf("{}", "[]", "0", "[\"\"]", "[{}]", "[{\"subjectId\":\"\"}]", "[[]]", "[[{}]]") } }
            ?: root.optJSONObject("subject") ?: root.optJSONObject("data")
        val sibling = if (picked === root.optJSONObject("subject")) root.optJSONObject("data") else root.optJSONObject("subject")
        sibling?.let { subj ->
            if (picked != null && subj !== picked) {
                val ks = subj.keys()
                while (ks.hasNext()) { val k = ks.next()
                    if (!picked.has(k) || picked.optString(k).isBlank() || picked.optString(k).trim().replace(" ", "") in listOf("{}", "[]", "0", "null", "[{}]", "[{\"subjectId\":\"\"}]", "[[]]", "[[{}]]", "{\"url\":\"\"}") || (k == "cover" && !validHttpUrl(picked.optString(k)) && !validHttpUrl(picked.optJSONObject(k)?.optString("url") ?: "")))
                        picked.put(k, subj.opt(k)) }
            }
        }
        return picked
    }

    private suspend fun dataOf(pathWithQuery: String, method: String = "GET", body: String? = null): JSONObject? {
        return pickData(request(pathWithQuery, method, body))
    }

    /** Optional/fallback paths: failure means "no data", never fatal. */
    private suspend fun dataOfOrNull(pathWithQuery: String): JSONObject? = try {
        dataOf(pathWithQuery)
    } catch (e: CancellationException) {
        throw e
    } catch (_: Exception) {
        null
    }

    // Series streams live on the web H5 API, not on the signed mobile API.
    private suspend fun webPlay(sid: String, se: Int, ep: Int, detailPath: String): JSONObject? {
        if (detailPath.isBlank()) return null
        val q = "subjectId=${Uri.encode(sid)}&se=$se&ep=$ep&detailPath=${Uri.encode(detailPath)}" +
            "&streamSignType=1&supportCodecs%5Bhevc%5D=1&supportCodecs%5Bh264%5D=1"
        val response = try {
            app.get("$WEB_HOST/wefeed-h5api-bff/subject/play?$q", allowRedirects = false, headers = mapOf(
                "User-Agent" to "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/154.0.0.0 Mobile Safari/537.36",
                "Origin" to WEB_HOST,
                "Referer" to "$WEB_HOST/movies/${Uri.encode(detailPath)}?id=${Uri.encode(sid)}&type=/movie/detail&detailSe=&detailEp=&lang=en",
                "Accept" to "application/json",
                "x-client-info" to "{\"timezone\":\"Asia/Calcutta\"}",
                "x-request-lang" to "en",
                "x-vip-restrict" to "0",
                "x-no-high-risk-restrict" to "0",
                "x-source" to "",
            ))
        } catch (e: CancellationException) { throw e } catch (_: Exception) { return null }
        if (response.code != 200) {
            // Close the body so the connection returns to the pool.
            try { response.body?.close() } catch (_: Exception) { }
            return null
        }
        return try {
            val t = response.body.stringCapped()
            if (!jsonDepthOk(t)) null else pickData(JSONObject(t))
        } catch (_: Exception) { null } catch (_: StackOverflowError) { null }
    }

    private fun jsonDepthOk(text: String): Boolean {
        var depth = 0; var inStr = false; var esc = false; var quote = '"'
        var i = 0
        while (i < text.length) {
            val ch = text[i]
            if (!inStr && ch == '/' && i + 1 < text.length && text[i + 1] == '*') {
                val end = text.indexOf("*/", i + 2); if (end < 0) break; i = end + 2; continue
            }
            if (!inStr && ch == '/' && i + 1 < text.length && text[i + 1] == '/' && (i == 0 || text[i - 1] in " \t\n\r,{[:=;")) {
                val end = text.indexOf('\n', i + 2); if (end < 0) break; i = end + 1; continue
            }
            i++
            if (inStr) {
                if (esc) esc = false else if (ch == '\\') esc = true else if (ch == quote) inStr = false
            } else when (ch) {
                '"' -> { inStr = true; quote = ch }
                '\'' -> { var j = i - 2; while (j >= 0 && text[j] in " \t\n\r") j--; if (j >= 0 && text[j] in ":,[{=;") { inStr = true; quote = ch } }
                '{', '[' -> if (++depth > 100) return false
                '}', ']' -> if (depth > 0) depth--
            }
        }
        return true
    }

    // ------------------------------------------------------------------ parse

    private fun subjectsOf(node: JSONObject?): List<JSONObject> = subjectsWithRaw(node).first
    private fun subjectsWithRaw(node: JSONObject?): Pair<List<JSONObject>, Int> {
        node ?: return emptyList<JSONObject>() to 0
        val out = mutableListOf<JSONObject>()
        var maxField = 0; var fieldTotal = 0; var resultsTotal = 0
        fun addAll(arr: JSONArray?) {
            if (arr == null || out.size >= 5000) return
            val _objCount = (0 until minOf(arr.length(), 10000)).count { arr.optJSONObject(it) != null }; maxField = maxOf(maxField, _objCount); fieldTotal += _objCount
            for (o in arr.objects()) {
                if (out.size >= 5000) break
                out += o
            }
        }
        addAll(node.optJSONArray("subjectList"))
        addAll(node.optJSONArray("subjects"))
        addAll(node.optJSONArray("items"))
        if (out.size < 5000) node.optJSONArray("results")?.objects()?.forEach { r ->
            val _before = fieldTotal; addAll(r.optJSONArray("subjects")); resultsTotal += fieldTotal - _before
        }
        // Dedup across merged fields, filling blanks from later copies.
        val byId = linkedMapOf<String, JSONObject>()
        val ordered = mutableListOf<JSONObject>()
        for (o in out) {
            val k = cleanId(o.optString("subjectId"))
            if (k == null) { ordered += o; continue }
            val prev = byId[k]
            if (prev == null) { byId[k] = o; ordered += o } else {
                val keys = o.keys()
                while (keys.hasNext()) {
                    val key = keys.next()
                    if (!prev.has(key) || prev.isNull(key) ||
                        ((prev.optString(key).isBlank() || prev.optString(key).trim() in listOf("{}", "[]", "0", "0000", "null") ||
                            (key == "cover" && !validHttpUrl(prev.optString(key)) && !validHttpUrl(prev.optJSONObject(key)?.optString("url") ?: "")) ||
                            prev.optJSONObject(key)?.let { obj ->
                                obj.optString("url").isBlank() &&
                                    (o.optJSONObject(key)?.optString("url")?.isNotBlank() == true || o.optString(key).startsWith("http"))
                            } == true ||
                            prev.optJSONArray(key)?.let { arr ->
                                (0 until arr.length()).all { arr.optString(it).isBlank() || arr.optString(it) in listOf("{}", "{\"url\":\"\"}", "{\"subjectId\":\"\"}") }
                            } == true) &&
                            o.optString(key).isNotBlank() && o.optString(key) !in listOf("{}", "[]"))) {
                        prev.put(key, o.opt(key))
                    }
                }
            }
        }
        return ordered to maxOf(ordered.size, maxField, if (resultsTotal > 0 && fieldTotal == resultsTotal && ordered.size >= 10) resultsTotal else 0)
    }

    private fun JSONArray.objects(limit: Int = 10000): List<JSONObject> =
        (0 until minOf(length(), limit)).mapNotNull { optJSONObject(it) }

    private val westernCountries = setOf(
        "united states", "usa", "united kingdom", "uk", "canada", "australia", "new zealand",
        "france", "germany", "spain", "italy", "ireland", "sweden", "norway", "denmark", "netherlands", "belgium", "austria", "switzerland", "poland", "portugal", "finland", "greece", "czech", "romania", "hungary", "iceland", "russia", "ukraine",
        "england", "scotland", "wales", "great britain", "britain", "america", "us", "czechia", "holland", "luxembourg", "croatia", "bulgaria", "slovakia", "slovenia", "estonia", "latvia", "lithuania", "malta", "cyprus"
    )

    private val westernRegexes = westernCountries.map { Regex("\\b" + Regex.escape(it) + "\\b") }
    private val yearRegex = Regex("\\b(18|19|20)\\d{2}\\b")
    private val indiaRegex = Regex(
        "(?<![a-z0-9])(india|indian|pakistan|pakistani|bangladesh|bangladeshi|nepal|nepali|nepalese|sri[ _-]?lanka|sri[ _-]?lankan|bollywood|hindi|tamil|telugu|malayalam|kannada|punjabi|bhojpuri|marathi|gujarati|bengali|urdu|sinhala)(?![a-z0-9])"
    )

    private fun JSONObject.allowedContent(strictWestern: Boolean = false): Boolean {
        val title = optString("title").trim().take(2000).takeIf { !it.let { v -> v.equals("null", true) || v.equals("undefined", true) } }.orEmpty().ifBlank { optString("name").trim().take(2000).takeIf { !it.let { v -> v.equals("null", true) || v.equals("undefined", true) } }.orEmpty() }.trim()
        if (title.isBlank()) return false
        val country = optString("countryName").trim().take(2000).lowercase(Locale.ROOT).replace(".", "")
        val genre = optString("genre").trim().take(2000).lowercase(Locale.ROOT)
        val hay = "$title $country $genre".lowercase(Locale.ROOT)
        // Whole words only: "indiana jones" must not match "india".
        if (indiaRegex.containsMatchIn(hay)) return false
        if (strictWestern && country.isBlank()) return false
        if (country.isBlank()) return true // keep unknowns, only block india signals above
        if (strictWestern) return westernRegexes.any { it.containsMatchIn(country.replace("-", " ").replace("_", " ")) }
        return true
    }

    private fun cleanId(raw: String): String? =
        raw.trim().takeIf { it.isNotBlank() && !it.let { v -> v.equals("null", true) || v.equals("undefined", true) } && !it.equals("movies", true) && !it.equals("NaN", true) && it != "0" && it != "-1" && it != "0.0" && it.length <= 100 && it.none { c -> c == '|' || c == '/' || c.code <= 32 || c.code == 127 } }

    private fun JSONObject.toSearchResponse(onlyType: TvType? = null, filterContent: Boolean = true, strictWestern: Boolean = false): SearchResponse? {
        val id = cleanId(optString("subjectId")) ?: return null
        val title = optString("title").trim().takeIf { !it.let { v -> v.equals("null", true) || v.equals("undefined", true) } }.orEmpty().ifBlank { optString("name").trim().takeIf { !it.let { v -> v.equals("null", true) || v.equals("undefined", true) } }.orEmpty() }.take(500).takeIf { it.isNotBlank() } ?: return null
        if (filterContent && !allowedContent(strictWestern)) return null
        val type = if (optInt("subjectType", 1) in listOf(2, 7) || optString("subjectType").contains("serie", true) || optString("subjectType").let { v -> v.equals("tv", true) || v.equals("tvseries", true) || v.equals("tv_series", true) || v.equals("tv series", true) || v.equals("tv-show", true) || v.equals("tv_show", true) || v.equals("tv show", true) }) TvType.TvSeries else TvType.Movie
        if (onlyType != null && type != onlyType) return null
        val cover = optJSONObject("cover")?.optString("url")?.takeIf { validHttpUrl(it) } ?: optString("cover").takeIf { validHttpUrl(it) }
        val year = Regex("(?<!\\d)(18|19|20)\\d{2}(?!\\d)").find(optString("releaseDate"))?.value?.toIntOrNull()?.takeIf { it in 1800..2100 }
        return if (type == TvType.TvSeries) newTvSeriesSearchResponse(title, "$id|0|0", type) {
            posterUrl = cover
            this.year = year
        } else newMovieSearchResponse(title, "$id|0|0", type) {
            posterUrl = cover
            this.year = year
        }
    }

    /** H5 web recommendations, unsigned. Non-fatal: empty list on any failure. */
    private suspend fun fetchRecommendations(id: String): List<SearchResponse> = try {
        val resp = app.get(
            "https://h5-api.aoneroom.com/wefeed-h5api-bff/subject/recommend?subjectId=${Uri.encode(id)}",
            headers = mapOf("User-Agent" to "Mozilla/5.0"),
            allowRedirects = false,
        )
        if (resp.code != 200) { resp.body?.close(); return emptyList() }
        val text = resp.body.stringCapped()
        if (!jsonDepthOk(text)) return emptyList()
        val seenRec = mutableSetOf<String>()
        val recItems = pickData(JSONObject(text))?.optJSONArray("movieItems")?.objects().orEmpty()
        val recById = linkedMapOf<String, JSONObject>()
        recItems.forEach { item ->
            val k = cleanId(item.optString("id")) ?: return@forEach
            val prev = recById[k]
            if (prev == null) recById[k] = item else {
                listOf("name", "title", "countryName", "genre", "cover", "tag", "subjectType").forEach { f ->
                    if ((prev.optString(f).isBlank() || prev.optString(f).trim() in listOf("0", "null", "{\"url\":\"\"}") || (f == "cover" && !validHttpUrl(prev.optString(f)) && !validHttpUrl(prev.optJSONObject(f)?.optString("url") ?: ""))) && item.optString(f).isNotBlank()) prev.put(f, item.opt(f))
                }
            }
        }
        recById.values.asSequence().mapNotNull { item ->
            val rid = cleanId(item.optString("id"))?.takeIf { it != id && seenRec.add(it) } ?: return@mapNotNull null
            val rname = item.optString("name").trim().take(2000).takeIf { !it.let { v -> v.equals("null", true) || v.equals("undefined", true) } }.orEmpty().ifBlank { item.optString("title").trim().take(2000).takeIf { !it.let { v -> v.equals("null", true) || v.equals("undefined", true) } }.orEmpty() }.takeIf { it.isNotBlank() } ?: return@mapNotNull null
            // Recommendations obey the same content filter as home/search.
            val probe = JSONObject().put("title", rname)
                .put("countryName", item.optString("countryName"))
                .put("genre", item.optString("genre"))
            if (!probe.allowedContent()) return@mapNotNull null
            val st = item.optString("subjectType")
            val type = if (item.optInt("subjectType", 1) in listOf(2, 7) ||
                st.contains("serie", ignoreCase = true) || st.equals("tv", true) || st.equals("tvseries", true) || st.equals("tv_series", true) || st.equals("tv series", true))
                TvType.TvSeries else TvType.Movie
            val poster = item.optString("cover").takeIf { validHttpUrl(it) } ?: item.optJSONObject("cover")?.optString("url")?.takeIf { validHttpUrl(it) }
            val ryear = yearRegex.find(item.optString("tag").take(500))?.value?.toIntOrNull()
                ?.takeIf { it in 1800..2100 }
            if (type == TvType.TvSeries) newTvSeriesSearchResponse(rname.take(500), "$rid|0|0", type) {
                this.posterUrl = poster
                this.year = ryear
            } else newMovieSearchResponse(rname.take(500), "$rid|0|0", type) {
                this.posterUrl = poster
                this.year = ryear
            }
        }?.take(50)?.toList() ?: emptyList()
    } catch (e: CancellationException) {
        throw e
    } catch (_: Exception) {
        emptyList()
    } catch (_: StackOverflowError) {
        emptyList()
    }

    // ------------------------------------------------------------------ API

    override suspend fun getMainPage(page: Int, request: MainPageRequest): HomePageResponse {
        val (kind, value) = request.data.split(":", limit = 2).let { it[0] to it.getOrElse(1) { "" } }
        val onlyType = when {
            kind == "list" && value.startsWith("1") -> TvType.Movie
            kind == "list" && value.startsWith("2") -> TvType.TvSeries
            else -> null
        }
        val strictWestern = kind == "ranking" && value == "5307082080063488480"
        val (raw, rawCount) = when (kind) {
            "ranking" -> subjectsWithRaw(
                dataOf("/wefeed-mobile-bff/tab/ranking-list?tabId=0&categoryType=$value&page=$page&perPage=20")
            )
            else -> {
                val channelId = value.substringAfter("|", value).ifBlank { "1" }
                val body = JSONObject()
                    .put("page", page).put("perPage", 20)
                    .put("channelId", channelId)
                    .put("classify", "All").put("country", "All")
                    .put("year", "All").put("genre", "All").put("sort", "Latest")
                    .toString()
                subjectsWithRaw(dataOf("/wefeed-mobile-bff/subject-api/list", "POST", body))
            }
        }
        val sorted = if (kind == "list") raw.sortedByDescending { it.optString("releaseDate").trim().takeIf { d -> d.length >= 8 && d[0].isDigit() }?.split("-")?.joinToString("-") { p -> p.padStart(2, '0') } ?: "" } else raw
        val list = sorted.asSequence().mapNotNull { it.toSearchResponse(onlyType, filterContent = true, strictWestern = strictWestern) }
            .distinctBy { it.url }.take(200).toList()

        // hasNext from the raw page size: a full page that filters down to
        // empty must not stop pagination.
        return newHomePageResponse(listOf(HomePageList(request.name, list)), hasNext = maxOf(raw.size, rawCount) >= 20)
    }

    override suspend fun search(query: String, page: Int): SearchResponseList {
        val body = JSONObject()
            .put("page", page).put("perPage", 20).put("keyword", query)
            .toString()
        val (raw, rawCount) = subjectsWithRaw(dataOf("/wefeed-mobile-bff/subject-api/search/v2", "POST", body))
        val list = raw.asSequence().mapNotNull { it.toSearchResponse(filterContent = true) }
            .distinctBy { it.url }.take(200).toList()
        return list.toNewSearchResponseList(hasNext = maxOf(raw.size, rawCount) >= 20)
    }

    override suspend fun load(url: String): LoadResponse {
        val raw = url.substringBefore("|").trim()
        val id = if (raw.contains("://") || raw.contains("/"))
            Regex("""\d{10,}""").find(raw)?.value ?: raw else raw
        if (id.isBlank()) throw IllegalArgumentException("MovieBoxHD: id kosong")
        val root = request("/wefeed-mobile-bff/subject-api/get?subjectId=${Uri.encode(id)}")
        val data = root.optJSONObject("data")?.takeIf { (it.optString("title").isNotBlank() && !it.optString("title").trim().let { v -> v.equals("null", true) || v.equals("undefined", true) }) || (it.optString("name").isNotBlank() && !it.optString("name").trim().let { v -> v.equals("null", true) || v.equals("undefined", true) }) }
            ?: root.optJSONObject("subject") ?: root.optJSONObject("data") ?: JSONObject()
        (if (data === root.optJSONObject("subject")) root.optJSONObject("data") else root.optJSONObject("subject"))?.let { subj ->
            if (subj !== data) {
                val ks = subj.keys()
                while (ks.hasNext()) { val k = ks.next(); if (!data.has(k) || data.optString(k).isBlank() || data.optString(k).trim().replace(" ", "") in listOf("{}", "[]", "0", "null", "{\"url\":\"\"}", "[{}]", "[{\"subjectId\":\"\"}]", "[[]]", "[[{}]]") || (k == "cover" && !validHttpUrl(data.optString(k)) && !validHttpUrl(data.optJSONObject(k)?.optString("url") ?: ""))) data.put(k, subj.opt(k)) }
            }
        }
        var altDetail: JSONObject? = null
        dataOfOrNull("/wefeed-mobile-bff/subject-api/get?subjectId=${Uri.encode(id)}&detail=1")?.also { altDetail = it }?.let { alt ->
            val ks = alt.keys()
            while (ks.hasNext()) { val k = ks.next()
                if (!data.has(k) || data.optString(k).isBlank() || data.optString(k).trim().replace(" ", "") in listOf("{}", "[]", "0", "null", "{\"url\":\"\"}", "[{}]", "[{\"subjectId\":\"\"}]", "[[]]", "[[{}]]") || (k == "cover" && !validHttpUrl(data.optString(k)) && !validHttpUrl(data.optJSONObject(k)?.optString("url") ?: ""))) data.put(k, alt.opt(k)) }
        }
        val titleRaw = data.optString("title").trim().takeIf { !it.let { v -> v.equals("null", true) || v.equals("undefined", true) } }.orEmpty().ifBlank { data.optString("name").trim().takeIf { !it.let { v -> v.equals("null", true) || v.equals("undefined", true) } }.orEmpty() }.take(1000)
        // Strip a trailing " [tag]" only; "[REC]" is a real title.
        val trimmedTitle = titleRaw.trim()
        val title = (if (trimmedTitle.endsWith("]") && trimmedTitle.contains(" ["))
            trimmedTitle.substringBeforeLast(" [") else trimmedTitle).trim()
            .ifBlank { trimmedTitle }
        if (title.isBlank()) throw Exception("MovieBoxHD: judul tidak ditemukan (id=$id)")
        val plot = data.optString("description").takeIf { !it.trim().let { v -> v.equals("null", true) || v.equals("undefined", true) } }.orEmpty().take(20000)
        val releaseDate = data.optString("releaseDate")
        val year = Regex("(?<!\\d)(18|19|20)\\d{2}(?!\\d)").find(releaseDate)?.value?.toIntOrNull()?.takeIf { it in 1800..2100 }
        val tags = data.optString("genre").takeIf { !it.trim().let { v -> v.equals("null", true) || v.equals("undefined", true) } }.orEmpty().trim().take(1000).split(",", "/", "|", ";", "&").map { it.trim().take(50) }.filter { it.isNotEmpty() && !it.let { v -> v.equals("null", true) || v.equals("undefined", true) } }.distinctBy { it.lowercase(Locale.ROOT) }.take(20)
        val poster = data.optJSONObject("cover")?.optString("url")?.takeIf { validHttpUrl(it) } ?: data.optString("cover").takeIf { validHttpUrl(it) }
        val isSeries = data.optInt("subjectType", 1) in listOf(2, 7) || data.optString("subjectType").contains("serie", true) || data.optString("subjectType").let { v -> v.equals("tv", true) || v.equals("tvseries", true) || v.equals("tv_series", true) || v.equals("tv series", true) || v.equals("tv-show", true) || v.equals("tv_show", true) || v.equals("tv show", true) }
        val score = data.optString("imdbRatingValue").trim().take(20).let { v -> val n = v.substringBefore("/").substringBefore("%").trim().replace(",", ".").toDoubleOrNull(); if ((v.replace(" ", "").contains("/100") || v.replace(" ", "").let { it.contains("/5") && !it.contains("/50") } || v.contains("%")) && n != null) if (v.replace(" ", "").let { it.contains("/5") && !it.contains("/50") } && !v.replace(" ", "").contains("/100")) n * 2 else n / 10 else n }
            ?.takeIf { it in 0.1..10.0 }?.let { Score.from10(it.toString()) }
        val actors = data.optJSONArray("staffList")?.objects()
            ?.filter { it.optInt("staffType") == 1 }
            ?.distinctBy { listOf(it.optString("name").trim().take(200), it.optString("character").take(200), it.optString("avatarUrl").takeIf { u -> validHttpUrl(u) } ?: "") }
            ?.mapNotNull { staff ->
                staff.optString("name").trim().take(200).takeIf { it.isNotBlank() && !it.let { v -> v.equals("null", true) || v.equals("undefined", true) } }?.let { n ->
                    ActorData(Actor(n, staff.optString("avatarUrl").takeIf { validHttpUrl(it) }), roleString = staff.optString("character").take(200))
                }
            }?.take(100) ?: emptyList()
        val recommendations = fetchRecommendations(id)

        if (!isSeries) {
            return newMovieLoadResponse(title, "$id|0|0", TvType.Movie, "$id|0|0") {
                this.posterUrl = poster
                this.plot = plot
                this.year = year
                this.tags = tags
                this.score = score
                this.actors = actors
                this.duration = parseDuration(data.optString("duration"))
                this.recommendations = recommendations
            }
        }

        // Series: seasons come from season-info, one call per dub (language variant).
        // Cap dub variants too: total episodes are bounded below, but
        // each dub is also a season-info request.
        altDetail?.optJSONArray("dubs")?.let { altDubs ->
                if (altDubs.objects().isNotEmpty()) {
                    val bySid = linkedMapOf<String, JSONObject>()
                    listOf(data.optJSONArray("dubs"), altDubs).forEach { arr ->
                        arr?.objects()?.forEach { d ->
                            val ds = cleanId(d.optString("subjectId")) ?: return@forEach
                            val cur = bySid[ds]
                            bySid[ds] = if (cur == null) d else cur.apply {
                                if (optString("lanName").isBlank() && d.optString("lanName").isNotBlank())
                                    put("lanName", d.optString("lanName"))
                                if (d.optBoolean("original")) put("original", true)
                            }
                        }
                    }
                    if (bySid.isNotEmpty()) {
                        val merged = org.json.JSONArray()
                        bySid.values.forEach { merged.put(it) }
                        data.put("dubs", merged)
                    }
                }
            }
        val subjectIds = mutableListOf(id)
        val dubNames = mutableMapOf<String, String>()
        val originalSids = mutableSetOf<String>()
        data.optJSONArray("dubs")?.objects()?.sortedByDescending { it.optBoolean("original") }?.forEach { dub ->
            val dsid = cleanId(dub.optString("subjectId")) ?: return@forEach
            if (dsid !in subjectIds && subjectIds.size < 8) subjectIds += dsid
            if (dsid !in subjectIds) return@forEach
            if (dub.optBoolean("original")) {
                originalSids += dsid
                dubNames[dsid] = dub.optString("lanName").trim().take(100).takeIf { !it.let { v -> v.equals("null", true) || v.equals("undefined", true) } }.orEmpty()
                    .takeIf { it.isNotBlank() } ?: "Original"
            } else if (dsid !in originalSids && (dsid !in dubNames || dubNames[dsid] == "Original")) {
                dub.optString("lanName").trim().take(100).takeIf { !it.let { v -> v.equals("null", true) || v.equals("undefined", true) } }.orEmpty().takeIf { it.isNotBlank() }?.let { dubNames[dsid] = it }
            }
        }

        // Episode titles from the resource pager, shared across dubs.
        // ponytail: cap 10 pages (~100 eps); later episodes fall back to S#E#
        val epTitles = mutableMapOf<String, String>()
        val titleResourceItems = mutableListOf<JSONObject>()
        var page = 1
        while (page <= 10 && (titleResourceItems.size < 10000 || epTitles.size < 10000)) {
            val res = dataOfOrNull("/wefeed-mobile-bff/subject-api/resource?subjectId=${Uri.encode(id)}&se=1&ep=1&page=$page") ?: break
            val pageItems = res.optJSONArray("list")?.objects() ?: emptyList()
            if (titleResourceItems.size < 10000)
                titleResourceItems += pageItems.take(10000 - titleResourceItems.size)
            pageItems.forEach { item ->
                // Same decode as the fallback episode list: field may be
                // ep or episode, plain or se*100+ep / se*10000+ep.
                val rawEp = (item.optInt("episode", 0).takeIf { it > 0 } ?: item.optInt("ep", 0))
                val itemSe = item.optInt("se", 0)
                val (se, ep) = when {
                    itemSe > 0 && rawEp >= 10000 && rawEp / 10000 == itemSe && rawEp % 10000 != 0 ->
                        itemSe to rawEp % 10000
                    itemSe > 0 && rawEp >= 100 && rawEp / 100 == itemSe && rawEp % 100 != 0 ->
                        itemSe to rawEp % 100
                    itemSe > 0 -> itemSe to rawEp
                    rawEp >= 10000 && rawEp % 10000 != 0 -> rawEp / 10000 to rawEp % 10000
                    rawEp >= 100 && rawEp % 100 != 0 -> rawEp / 100 to rawEp % 100
                    else -> 1 to rawEp
                }
                val t = item.optString("title").trim().take(500).takeIf { it.isNotBlank() } ?: return@forEach
                if (se in 1..100 && ep in 1..10000 && epTitles.size < 10000 &&
                    "$se|$ep" !in epTitles) epTitles["$se|$ep"] = t
            }
            if (res.optJSONObject("pager")?.optBoolean("hasMore") != true) break
            page++
        }
        fun epName(sid: String, se: Int, ep: Int): String {
            val base = epTitles["$se|$ep"] ?: "S$se E$ep"
            val dub = dubNames[sid]
            return if (dub.isNullOrBlank()) base else "$base ($dub)"
        }

        val episodes = mutableListOf<Episode>()
        val seen = mutableSetOf<String>()
        for (sid in subjectIds) {
            if (episodes.size >= 10000) break
            val seasons = dataOfOrNull("/wefeed-mobile-bff/subject-api/season-info?subjectId=${Uri.encode(sid)}")
                ?.optJSONArray("seasons")?.objects() ?: emptyList()
            var seasonCount = 0
            val seenSeasons = mutableSetOf<Int>()
            val processedMaxEp = mutableMapOf<Int, Int>()
            for (season in seasons) {
                val se = season.optInt("se", 1)
                // Bound server values AND the aggregate: per-field caps
                // alone still allow 100 seasons x 5000 eps x N dubs.
                if (se !in 1..100) continue
                if (season.optInt("maxEp", 0) <= 0) continue
                if (se !in seenSeasons) {
                    if (seasonCount >= 100) continue
                    seenSeasons += se
                    seasonCount++
                }
                if (episodes.size >= 10000) break
                val maxEp = season.optInt("maxEp", 0).coerceIn(0, 10000)
                val already = processedMaxEp[se] ?: 0
                if (maxEp <= already) continue
                processedMaxEp[se] = maxEp
                for (ep in (already + 1)..maxEp) {
                    if (episodes.size >= 10000) break
                    val key = "$sid|$se|$ep"
                    if (!seen.add(key)) continue
                    episodes += newEpisode(key, {
                        this.season = se
                        this.episode = ep
                        this.name = epName(sid, se, ep)
                    }, false)
                }
            }
        }
        fun decodeEp(item: JSONObject): Pair<Int, Int>? {
            val rawEp = (item.optInt("episode", 0).takeIf { it > 0 } ?: item.optInt("ep", 0))
            if (rawEp <= 0) return null
            val itemSe = item.optInt("se", 0)
            val se: Int; val ep: Int
            when {
                itemSe > 0 && rawEp >= 10000 && rawEp / 10000 == itemSe && rawEp % 10000 != 0 ->
                    { se = itemSe; ep = rawEp % 10000 }
                itemSe > 0 && rawEp >= 100 && rawEp / 100 == itemSe && rawEp % 100 != 0 ->
                    { se = itemSe; ep = rawEp % 100 }
                itemSe > 0 -> { se = itemSe; ep = rawEp }
                rawEp >= 10000 && rawEp % 10000 != 0 -> { se = rawEp / 10000; ep = rawEp % 10000 }
                rawEp >= 100 && rawEp % 100 != 0 -> { se = rawEp / 100; ep = rawEp % 100 }
                else -> { se = 1; ep = rawEp }
            }
            return if (se in 1..100 && ep in 1..10000) se to ep else null
        }
        for (sid in subjectIds) {
            if (episodes.size >= 10000) break
            // Merge the full resource pager (dedup via seen): partial
            // season-info can hide episodes on any later page, and there
            // is no cheaper signal than reading the pages (max 10/dub).
            val list = if (sid == id) titleResourceItems else {
                val items = mutableListOf<JSONObject>()
                var fpage = 1
                while (fpage <= 10 && items.size < 10000) {
                    val res = dataOfOrNull("/wefeed-mobile-bff/subject-api/resource?subjectId=${Uri.encode(sid)}&se=1&ep=1&page=$fpage") ?: break
                    val pageItems = res.optJSONArray("list")?.objects() ?: emptyList()
                    items += pageItems.take(10000 - items.size)
                    if (res.optJSONObject("pager")?.optBoolean("hasMore") != true) break
                    fpage++
                }
                items
            }
            for (item in list) {
                if (episodes.size >= 10000) break
                // Encoded forms decoded in decodeEp; plain multiples of
                // 100 stay plain (ep 0 would look like a movie).
                val (se, ep) = decodeEp(item) ?: continue
                val key = "$sid|$se|$ep"
                if (!seen.add(key)) continue
                episodes += newEpisode(key, { this.season = se; this.episode = ep; this.name = epName(sid, se, ep) }, false)
            }
        }
        if (episodes.isEmpty()) {
            episodes += newEpisode("$id|1|1", { this.season = 1; this.episode = 1; this.name = "Episode 1" }, false)
        }

        return newTvSeriesLoadResponse(title, "$id|0|0", TvType.TvSeries, episodes) {
            this.posterUrl = poster
            this.plot = plot
            this.year = year
            this.tags = tags
            this.score = score
            this.actors = actors
            this.recommendations = recommendations
        }
    }

    private fun parseDuration(rawValue: String): Int? {
        val value = rawValue.trim().take(100)
        if (value.isBlank() || value.trim().startsWith("-")) return null
        Regex("^(?:(\\d+(?:\\.\\d+)?)\\s*(?:h|hours?|hrs?))?\\s*(?:(\\d+(?:\\.\\d+)?)\\s*(?:m|minutes?|mins?))?\\s*(?:(\\d+(?:\\.\\d+)?)\\s*(s|seconds?|secs?)?)?$", RegexOption.IGNORE_CASE)
            .find(value.trim())?.let { m ->
                val plainNumber = m.groupValues[1].isEmpty() && m.groupValues[2].isEmpty() &&
                    !value.contains("s", true)
                if (!plainNumber && m.groupValues.drop(1).any { it.isNotEmpty() }) {
                    val bareAfterHour = m.groupValues[1].isNotEmpty() &&
                        m.groupValues[2].isEmpty() && m.groupValues[4].isEmpty()
                    val secs = (m.groupValues[1].toDoubleOrNull() ?: 0.0) * 3600 +
                        (m.groupValues[2].toDoubleOrNull() ?: 0.0) * 60 +
                        (m.groupValues[3].toDoubleOrNull() ?: 0.0) * if (bareAfterHour) 60 else 1
                    if (secs <= 0) return null
                    return kotlin.math.ceil(secs / 60).toLong().takeIf { it in 1..100000 }?.toInt()
                }
            }
        // "1:30:00" / "90:00" clock form first, then "1h 30m", then plain minutes.
        Regex("^(\\d+):(\\d{1,2})(?::(\\d{1,2}))?$").find(value.trim())?.let { m ->
            val a = m.groupValues[1].toIntOrNull() ?: return null
            val b = m.groupValues[2].toIntOrNull() ?: return null
            if (b >= 60) return null
            val secs = if (m.groupValues[3].isNotEmpty()) {
                val c = m.groupValues[3].toIntOrNull() ?: return null
                if (c >= 60) return null
                a.toLong() * 3600 + b * 60L + c
            } else a.toLong() * 60 + b
            if (secs <= 0) return null
            return ((secs + 59) / 60).takeIf { it in 1..100000 }?.toInt()
        }
        Regex("(\\d+(?:\\.\\d+)?)\\s*h", RegexOption.IGNORE_CASE).find(value)?.let { hours ->
            val h = hours.groupValues[1].toDoubleOrNull() ?: return null
            // "2h45" and "2h 45m" both carry the minutes after the hour.
            val rest = value.substring(hours.range.last + 1)
            val secAfter = Regex("^\\s*(\\d+)\\s*s", RegexOption.IGNORE_CASE).find(rest)
            if (secAfter != null) {
                val secs = secAfter.groupValues[1].toLongOrNull() ?: 0
                return (h * 60 + (secs + 59) / 60).toLong().takeIf { it in 1..100000 }?.toInt()
            }
            val minutes = Regex("(\\d+)").find(rest)?.groupValues?.get(1)?.toLongOrNull() ?: 0
            return (h * 60 + minutes).toLong().takeIf { it in 1..100000 }?.toInt()
        }
        // Seconds-only durations round up to a minute, not 45 minutes.
        Regex("^(\\d+)\\s*s$", RegexOption.IGNORE_CASE).find(value.trim())?.let { sec ->
            val v = sec.groupValues[1].toLongOrNull() ?: return null
            return ((v + 59) / 60).takeIf { it in 1..100000 }?.toInt()
        }
        if (value.contains(":")) return null
        return Regex("(\\d+(?:\\.\\d+)?)").find(value)?.groupValues?.get(1)?.toDoubleOrNull()?.let { kotlin.math.ceil(it).toLong() }
            ?.takeIf { it in 1..100000 }?.toInt()
    }

    private fun validHttpUrl(url: String): Boolean {
        if (url.length > 8192 || url.any { it.code <= 32 || it.code == 127 }) return false
        // OkHttp treats backslash as slash in special schemes:
        // 127.0.0.1\@example.com hides the real (private) host behind
        // the @. A plain backslash path separator stays allowed.
        val authSeg = url.substringAfter("://", "").substringBefore("/").substringBefore("\\").substringBefore("?").substringBefore("#")
        if ("@" in authSeg) return false
        if (!url.startsWith("http://", true) && !url.startsWith("https://", true)) return false
        var authority = url.substringAfter("://", "").substringBefore("/").substringBefore("\\").substringBefore("?").substringBefore("#")
        if ("@" in authority) authority = authority.substringAfterLast("@")
        if (authority.startsWith("[")) {
            val close = authority.indexOf(']')
            if (close <= 1) return false
            val inside = authority.substring(1, close)
            if (!inside.contains(":") || inside.any { it !in "0123456789abcdefABCDEF:." }) return false
            if (inside.split(":").any { g -> if (g.contains(".")) g.split(".").any { it.length > 3 } else g.length > 4 }) return false
            if (inside.count { it == ':' } < 2 && !inside.contains("::")) return false
            if (inside.indexOf("::") != inside.lastIndexOf("::") || inside.contains(":::") || inside.startsWith(":") && !inside.startsWith("::") ||
                inside.endsWith(":") && !inside.endsWith("::")) return false
            var low6 = inside.lowercase(Locale.ROOT)
            low6 = low6.split(":").joinToString(":") { g ->
                if (g.isEmpty() || g.contains(".")) g else g.trimStart('0').ifEmpty { "0" }
            }
            if (low6.startsWith("64:ff9b:") || low6.startsWith("64:ff9b:1:") ||
                low6.startsWith("::ffff:0:")) {
                val tail = low6.substringAfterLast(":")
                val prev = low6.removeSuffix(":$tail").substringAfterLast(":")
                val hi = prev.toIntOrNull(16); val lo = tail.toIntOrNull(16)
                if (hi != null && lo != null) {
                    val o1 = hi shr 8; val o2 = hi and 255
                    if (o1 in listOf(0, 10, 127) || (o1 == 172 && o2 in 16..31) ||
                        (o1 == 192 && o2 == 168) || (o1 == 169 && o2 == 254) ||
                        (o1 == 100 && o2 in 64..127) || (o1 == 198 && o2 in 18..19) || (o1 == 192 && o2 == 0) || (o1 == 192 && o2 == 2) || (o1 == 198 && o2 == 51) || (o1 == 203 && o2 == 113) || o1 >= 224) return false
                }
                if (tail.contains(".")) {
                    val o = tail.split(".").map { it.toIntOrNull() }
                    if (o.size == 4 && o.all { it != null }) {
                        val oo = o.filterNotNull()
                        if (oo[0] in listOf(0, 10, 127) || (oo[0] == 172 && oo[1] in 16..31) ||
                            (oo[0] == 192 && oo[1] == 168) || (oo[0] == 169 && oo[1] == 254) ||
                            (oo[0] == 100 && oo[1] in 64..127) || (oo[0] == 198 && oo[1] in 18..19) || (oo[0] == 192 && oo[1] == 0) || (oo[0] == 192 && oo[1] == 2) || (oo[0] == 198 && oo[1] == 51) || (oo[0] == 203 && oo[1] == 113) || oo[0] >= 224) return false
                    }
                }
            }
            if (low6 == "::1" || low6 == "0:0:0:0:0:0:0:1" || low6 == "::" ||
                low6.startsWith("fe8") || low6.startsWith("fe9") ||
                low6.startsWith("fea") || low6.startsWith("feb") ||
                low6.startsWith("fc") || low6.startsWith("fd") || low6.startsWith("ff")) return false
            if (low6.contains(".")) {
                val headGroups = low6.split(":").filter { it.isNotEmpty() && !it.contains(".") }
                    .mapNotNull { it.toIntOrNull(16) }
                if (headGroups.firstOrNull() in 0xfec0..0xfeff) return false
                val mappedOrNat64 = headGroups.firstOrNull() == 0xffff ||
                    headGroups == listOf(0x64, 0xff9b) ||
                    headGroups == listOf(0x64, 0xff9b, 0, 0, 0, 0) ||
                    (headGroups.size == 6 && headGroups.take(5).all { it == 0 } && headGroups[5] == 0xffff) ||
                    headGroups == listOf(0, 0xffff) || headGroups == listOf(0, 0, 0xffff) || headGroups == listOf(0x64, 0xff9b, 0)
                if (headGroups.size >= 2 && headGroups[0] == 0x3fff && headGroups[1] < 0x1000) return false
                if (headGroups.size == 1 && headGroups[0] == 0x3fff) return false
                if (low6.startsWith("::") && !low6.startsWith("::ffff:") && !mappedOrNat64) return false
                if (!mappedOrNat64 && headGroups.isNotEmpty() && headGroups[0] !in 0x2000..0x3fff) return false
                if (headGroups.size >= 3 && headGroups[0] == 0x64 && headGroups[1] == 0xff9b && headGroups[2] == 1) return false
                if (headGroups.size >= 2 && headGroups[0] == 0x2001 &&
                    (headGroups[1] == 0xdb8 || headGroups[1] < 0x200)) return false
                if (low6.startsWith("2001::") || low6.startsWith("2001:0:")) return false
                if (headGroups.firstOrNull() == 0x100) return false
                if (headGroups.firstOrNull() == 0x2001 &&
                    (headGroups.size == 1 || headGroups[1] in listOf(0, 2))) return false
                if (headGroups.firstOrNull() == 0x2002 && headGroups.size == 1) return false
                if (headGroups.firstOrNull() == 0x2002 && headGroups.size >= 2) {
                    val o1 = headGroups[1] shr 8; val o2 = headGroups[1] and 255
                    if (o1 in listOf(0, 10, 127) || (o1 == 172 && o2 in 16..31) ||
                        (o1 == 192 && o2 == 168) || (o1 == 169 && o2 == 254) ||
                        (o1 == 100 && o2 in 64..127) || (o1 == 198 && o2 in 18..19) ||
                        (o1 == 192 && o2 == 0) || (o1 == 192 && o2 == 2) || (o1 == 198 && o2 == 51) || (o1 == 203 && o2 == 113) || o1 >= 224) return false
                }
                val hexGroups = low6.split(":").filter { it.isNotEmpty() && !it.contains(".") }
                if (hexGroups.size > 6 || hexGroups.any { it.length > 4 }) return false
                if (!low6.contains("::") && hexGroups.size != 6) return false
                if (low6.contains("::") && hexGroups.size > 5) return false
                if (low6.split(":").count { it.contains(".") } != 1 ||
                    !low6.substringAfterLast(":").contains(".")) return false
                val v4 = low6.substringAfterLast(":")
                if (v4.split(".").any { it.length > 1 && it.startsWith("0") }) return false
                val oct = v4.split(".").map { it.toIntOrNull() }
                if (oct.size != 4 || oct.any { it == null || it !in 0..255 }) return false
                val o = oct.filterNotNull()
                if (o[0] in listOf(0, 10, 127) || (o[0] == 172 && o[1] in 16..31) ||
                    (o[0] == 192 && o[1] == 168) || (o[0] == 169 && o[1] == 254) ||
                    (o[0] == 100 && o[1] in 64..127) || (o[0] == 198 && o[1] in 18..19) || (o[0] == 192 && o[1] == 0) || (o[0] == 192 && o[1] == 2) || (o[0] == 198 && o[1] == 51) || (o[0] == 203 && o[1] == 113) || o[0] >= 224) return false
            } else {
                val groups = low6.split(":").filter { it.isNotEmpty() }
                if (groups.size > 8 || groups.any { it.length > 4 }) return false
                if (!low6.contains("::") && groups.size != 8) return false
                if (low6.contains("::") && groups.size > 7) return false
                // Expanded forms: unspecified/loopback/compatible in
                // any spelling (0::, ::0, 0:0:...:7f00:1) is private.
                val vals = groups.map { it.toIntOrNull(16) }
                if (vals.any { it == null }) return false
                val expanded = if (low6.contains("::")) {
                    val head = low6.substringBefore("::").split(":").filter { it.isNotEmpty() }
                    val tailG = low6.substringAfter("::").split(":").filter { it.isNotEmpty() }
                    head.map { it.toInt(16) } + List(8 - head.size - tailG.size) { 0 } +
                        tailG.map { it.toInt(16) }
                } else vals.filterNotNull()
                if (expanded.size == 8) {
                    if (expanded[0] in 0xfec0..0xfeff) return false
                    val mappedNat = (expanded.take(5).all { it == 0 } && expanded[5] == 0xffff) ||
                        (expanded.take(4).all { it == 0 } && expanded[4] == 0xffff && expanded[5] == 0) ||
                        (expanded[0] == 0x64 && expanded[1] == 0xff9b && expanded.subList(2, 6).all { it == 0 })
                    if (!mappedNat && expanded[0] !in 0x2000..0x3fff) return false
                    if (expanded[0] == 0x3fff && expanded[1] < 0x1000) return false
                    if (expanded[0] == 0x64 && expanded[1] == 0xff9b && expanded[2] == 1) return false
                    if (expanded[0] == 0x2001 && (expanded[1] == 0xdb8 || expanded[1] < 0x200)) return false
                    if (expanded[0] == 0x100 && expanded[1] == 0 && expanded[2] == 0 && expanded[3] == 0) return false
                    if (expanded[0] == 0x2001 && expanded[1] == 0) return false
                    if (expanded[0] == 0x2001 && expanded[1] == 2 && expanded[2] == 0) return false
                    if (expanded[0] == 0x2002) {
                        val o1 = expanded[1] shr 8; val o2 = expanded[1] and 255
                        if (o1 in listOf(0, 10, 127) || (o1 == 172 && o2 in 16..31) ||
                            (o1 == 192 && o2 == 168) || (o1 == 169 && o2 == 254) ||
                            (o1 == 100 && o2 in 64..127) || (o1 == 198 && o2 in 18..19) ||
                            (o1 == 192 && o2 == 0) || (o1 == 192 && o2 == 2) || (o1 == 198 && o2 == 51) || (o1 == 203 && o2 == 113) || o1 >= 224) return false
                    }
                    if (expanded.all { it == 0 }) return false
                    if (expanded.take(7).all { it == 0 } && expanded[7] == 1) return false
                    val mappedExp = expanded.take(5).all { it == 0 } && expanded[5] == 0xffff
                    val translatedExp = expanded.take(4).all { it == 0 } &&
                        expanded[4] == 0xffff && expanded[5] == 0
                    if (expanded.take(6).all { it == 0 } || mappedExp || translatedExp) {
                        val o1 = expanded[6] shr 8; val o2 = expanded[6] and 255
                        if (o1 in listOf(0, 10, 127) || (o1 == 172 && o2 in 16..31) ||
                            (o1 == 192 && o2 == 168) || (o1 == 169 && o2 == 254) ||
                            (o1 == 100 && o2 in 64..127) || (o1 == 198 && o2 in 18..19) || (o1 == 192 && o2 == 0) || (o1 == 192 && o2 == 2) || (o1 == 198 && o2 == 51) || (o1 == 203 && o2 == 113) || o1 >= 224) return false
                    }
                }
                val mapped = (low6.startsWith("::ffff:") || low6.startsWith("0:0:0:0:0:ffff:") ||
                    (low6.startsWith("::") && groups.size == 2))
                if (mapped && groups.size >= 2) {
                    val hi = groups[groups.size - 2].toIntOrNull(16)
                    val lo = groups[groups.size - 1].toIntOrNull(16)
                    if (hi != null && lo != null) {
                        val o1 = hi shr 8; val o2 = hi and 255
                        if (o1 in listOf(0, 10, 127) || (o1 == 172 && o2 in 16..31) ||
                            (o1 == 192 && o2 == 168) || (o1 == 169 && o2 == 254) ||
                            (o1 == 100 && o2 in 64..127) || (o1 == 198 && o2 in 18..19) || (o1 == 192 && o2 == 0) || (o1 == 192 && o2 == 2) || (o1 == 198 && o2 == 51) || (o1 == 203 && o2 == 113) || o1 >= 224) return false
                    }
                }
            }
            val rest = authority.substring(close + 1)
            if (rest.isNotEmpty() && (!rest.startsWith(":") || rest.drop(1).any { it !in '0'..'9' } ||
                rest.drop(1).toIntOrNull() !in 1..65535)) return false
            return true
        }
        var host = authority.substringBefore(":")
        if (host.endsWith(".")) host = host.dropLast(1)
        if (":" in authority && (authority.substringAfter(":").any { it !in '0'..'9' } ||
            authority.substringAfter(":").toIntOrNull() !in 1..65535)) return false
        if (host.isBlank() || host.length > 253 || !host.contains(".")) return false
        val hostLow = host.lowercase(Locale.ROOT)
        if (hostLow == "localhost" || hostLow.endsWith(".localhost") ||
            hostLow == "localhost.localdomain" || hostLow.endsWith(".localhost.localdomain") ||
            hostLow == "home.arpa" || hostLow == "fritz.box" || hostLow == "router.asus.com" || hostLow == "tplinkwifi.net" || hostLow.endsWith("fritz.box") || hostLow.endsWith("router.asus.com") || hostLow.endsWith("tplinkwifi.net") || hostLow.endsWith("routerlogin.net") || hostLow.endsWith("routerlogin.com") || hostLow == "speedport.ip" || hostLow.endsWith("freebox.fr") || hostLow.endsWith("asusrouter.com") || hostLow.endsWith("miwifi.com") || hostLow.endsWith("tplinkmodem.net") || hostLow.endsWith("localtest.me") || hostLow.endsWith("lvh.me") || hostLow.endsWith("vcap.me") || hostLow.endsWith("traefik.me") || hostLow.endsWith("local.gd") || hostLow.endsWith("fuf.me") || hostLow.endsWith("localhost.direct") || hostLow == "42foo.com" || hostLow == "smackaho.st" || hostLow == "ratchetlocal.com" || hostLow.endsWith("localho.st") || hostLow.endsWith("point2this.com") || hostLow == "gateway.2wire.net" || hostLow.endsWith("attlocal.net") || hostLow.endsWith("tplinkrepeater.net") || hostLow == "fritz.repeater" || hostLow.endsWith("localtls.dev") || hostLow.endsWith("mwlogin.net") || hostLow.endsWith("tendawifi.com") || hostLow == "easy.box" || hostLow == "kabel.box" || hostLow.endsWith("linksyssmartwifi.com") || hostLow.endsWith("melogin.cn") || hostLow.endsWith("myfiosgateway.com") || hostLow == "fritz.nas" || hostLow.endsWith("tplinklogin.net") || hostLow.endsWith("tplinkextender.net") || hostLow.endsWith("tplinkplc.net") || hostLow.endsWith("mynetworksettings.com") || hostLow.endsWith("orbilogin.com") || hostLow.endsWith("mywifiext.net") || hostLow.endsWith("mywifiext.com") || hostLow.endsWith("tplogin.cn") || hostLow.endsWith("falogin.cn") || hostLow.endsWith("hiwifi.com") || hostLow == "o2.box" || hostLow == "extender.linksys.com" || hostLow == "setup.ampedwireless.com" || hostLow.endsWith("tplinkdeco.net") || hostLow.endsWith("orbilogin.net") || hostLow == "my.keenetic.net" || hostLow == "mabbox.bytel.fr" || hostLow.endsWith("netgearlogin.com") || hostLow.endsWith("netgearlogin.net") || hostLow.endsWith("dlinkrouter.com") || hostLow.endsWith("itotolink.net") || hostLow.endsWith("netis.cc") || hostLow == "vodafone.station" || hostLow == "hi.link" || hostLow == "connect.box" || hostLow == "alice.box" || hostLow == "repeater.asus.com" || hostLow.endsWith("aterm.me") || hostLow == "ntt.setup" || hostLow == "belkin.range" || hostLow == "mijnmodem.kpn" || hostLow == "luyou.360.cn" || hostLow == "router.synology.com" || hostLow.endsWith("cudy.net") || hostLow.endsWith("cudyre.net") || hostLow == "pocket.wifi" || hostLow == "vodafone.connect" || hostLow == "zyxel.box" || hostLow.endsWith("zyxelwifi.com") || hostLow.endsWith("att.local.net") || hostLow == "dishy.starlink.com" || hostLow == "my.meraki.com" || hostLow == "unleashed.ruckuswireless.com" || hostLow == "instant.arubanetworks.com" || hostLow == "pi.hole" || hostLow == "jiofiber.local.html" || hostLow.endsWith("myfritz.net") || hostLow.endsWith("asuscomm.com") || hostLow.endsWith("quickconnect.to") || hostLow.endsWith("tplinkdns.com") || hostLow.endsWith("mynetgear.com") || hostLow.endsWith("dlinkddns.com") || hostLow == "jiofi.local.html" || hostLow == "homerouter.cpe" || hostLow.endsWith("duckdns.org") || hostLow.endsWith("no-ip.com") || hostLow.endsWith("no-ip.org") || hostLow.endsWith("ddns.net") || hostLow.endsWith("dyndns.org") || hostLow.endsWith("dynu.com") || hostLow.endsWith("dynv6.net") || hostLow.endsWith("hopto.org") || hostLow.endsWith("zapto.org") || hostLow.endsWith("sytes.net") || hostLow.endsWith("dynalias.com") || hostLow.endsWith("freemyip.com") || hostLow.endsWith("changeip.com") || hostLow.endsWith("afraid.org") || hostLow.endsWith("ngrok.io") || hostLow.endsWith("ngrok.app") || hostLow.endsWith("ngrok-free.app") || hostLow.endsWith("trycloudflare.com") || hostLow.endsWith("loca.lt") || hostLow.endsWith("serveo.net") || hostLow.endsWith("localhost.run") || hostLow.endsWith("myqnapcloud.com") || hostLow.endsWith("myasustor.com") || hostLow.endsWith("buffalonas.com") || hostLow.endsWith(".ts.net") || hostLow.endsWith("pagekite.me") || hostLow.endsWith("localtunnel.me") || hostLow.endsWith("synology.me") || hostLow.endsWith("ui.nabu.casa") || hostLow.endsWith("glddns.com") || hostLow.endsWith("cfargotunnel.com") || hostLow.endsWith("plex.direct") || hostLow.endsWith("sn.mynetname.net") || hostLow.endsWith("myds.me") || hostLow.endsWith("diskstation.me") || hostLow.endsWith("keenetic.link") || hostLow.endsWith("keenetic.pro") || hostLow.endsWith("drayddns.com") || hostLow.endsWith("noip.com") || hostLow.endsWith("myftp.org") || hostLow.endsWith("servehttp.com") || hostLow.endsWith("myvnc.com") || hostLow.endsWith("webhop.me") || hostLow.endsWith("serveminecraft.net") || hostLow.endsWith("bounceme.net") || hostLow.endsWith("redirectme.net") || hostLow.endsWith("viewdns.net") || hostLow.endsWith("pinggy.link") || hostLow.endsWith("localxpose.io") || hostLow.endsWith("lhr.life") || hostLow.endsWith("devtunnels.ms") || hostLow.endsWith("serveousercontent.com") || hostLow.endsWith("bore.pub") || hostLow.endsWith("tunnelto.dev") || hostLow.endsWith("sharedwithexpose.com") || hostLow.endsWith("loclx.io") || hostLow.endsWith("zrok.io") || hostLow.endsWith("tunnelmole.net") || hostLow.endsWith("portmap.io") || hostLow.endsWith("portmap.host") || hostLow.endsWith("localcan.dev") || hostLow.endsWith("trylocalcan.com") || hostLow.endsWith("loophole.site") || hostLow.endsWith("tnas.link") || hostLow.endsWith("tnas2.link") || hostLow.endsWith("netbird.cloud") || hostLow.endsWith("ddnsfree.com") || hostLow.endsWith("ddnsgeek.com") || hostLow.endsWith("freeddns.org") || hostLow.endsWith("kozow.com") || hostLow.endsWith("mywire.org") || hostLow.endsWith("webredirect.org") || hostLow.endsWith("no-ip.biz") || hostLow.endsWith("no-ip.info") || hostLow.endsWith("no-ip.net") || hostLow.endsWith("dyndns-home.com") || hostLow.endsWith("dyndns-at-home.com") || hostLow.endsWith("dyndns-office.com") || hostLow.endsWith("dyndns-remote.com") || hostLow.endsWith("dyndns-server.com") || hostLow.endsWith("wdmycloud.com") || hostLow.endsWith("mycloud.com") || hostLow.endsWith("nabu.casa") || hostLow.endsWith("servegame.com") || hostLow.endsWith("serveftp.com") || hostLow.endsWith("gotdns.com") || hostLow.endsWith("homeip.net") || hostLow.endsWith("homelinux.com") || hostLow.endsWith("homelinux.net") || hostLow.endsWith("homelinux.org") || hostLow.endsWith("dnsalias.com") || hostLow.endsWith("dnsalias.net") || hostLow.endsWith("dnsalias.org") || hostLow.endsWith("dyndns.biz") || hostLow.endsWith("dyndns.info") || hostLow.endsWith("dyndns.tv") || hostLow.endsWith("dyndns.ws") || hostLow.endsWith("mooo.com") || hostLow.endsWith("chickenkiller.com") || hostLow.endsWith("crabdance.com") || hostLow.endsWith("ignorelist.com") || hostLow.endsWith("twilightparadox.com") || hostLow.endsWith("homeftp.net") || hostLow.endsWith("homeftp.org") || hostLow.endsWith("homedns.org") || hostLow.endsWith("ath.cx") || hostLow.endsWith("mine.nu") || hostLow.endsWith("podzone.net") || hostLow.endsWith("podzone.org") || hostLow.endsWith("selfip.com") || hostLow.endsWith("selfip.net") || hostLow.endsWith("selfip.org") || hostLow.endsWith("servebbs.com") || hostLow.endsWith("servebbs.net") || hostLow.endsWith("servebbs.org") || hostLow.endsWith("servegame.org") || hostLow.endsWith("serveftp.org") || hostLow.endsWith("no-ip.ca") || hostLow.endsWith("myftp.biz") || hostLow.endsWith("dscloud.me") || hostLow.endsWith("dscloud.biz") || hostLow.endsWith("dscloud.mobi") || hostLow.endsWith("familyds.com") || hostLow.endsWith("familyds.net") || hostLow.endsWith("familyds.org") || hostLow.endsWith("dsmycloud.com") || hostLow.endsWith("dtdns.net") || hostLow.endsWith("dnsdynamic.org") || hostLow.endsWith("changeip.net") || hostLow.endsWith("changeip.org") || hostLow.endsWith("ipv64.net") || hostLow.endsWith("ddnss.de") || hostLow.endsWith("servebeer.com") || hostLow.endsWith("serveblog.net") || hostLow.endsWith("servemp3.com") || hostLow.endsWith("dyn-o-saur.com") || hostLow.endsWith("kicks-ass.net") || hostLow.endsWith("is-a-geek.com") || hostLow.endsWith("webhop.biz") || hostLow.endsWith("3322.org") || hostLow.endsWith("oicp.net") || hostLow.endsWith("vicp.cc") || hostLow.endsWith("cpolar.io") || hostLow.endsWith("ezconnect.to") || hostLow.endsWith("spdns.de") || hostLow.endsWith("dynaccess.com") || hostLow.endsWith("dnsdojo.com") || hostLow.endsWith("strangled.net") || hostLow.endsWith(".us.to") || hostLow.endsWith("i234.me") || hostLow.endsWith("mycloudnas.com") || hostLow.endsWith("noip.me") || hostLow.endsWith("gotdns.org") || hostLow.endsWith("webhop.net") || hostLow.endsWith("readycloud.netgear.com") || hostLow.endsWith("homeunix.com") || hostLow.endsWith("homeunix.net") || hostLow.endsWith("homeunix.org") || hostLow.endsWith("hobby-site.com") || hostLow.endsWith("hobby-site.org") || hostLow.endsWith("is-a-chef.com") || hostLow.endsWith("is-a-geek.net") || hostLow.endsWith("is-a-geek.org") || hostLow.endsWith("is-a-guru.com") || hostLow.endsWith("is-a-knight.org") || hostLow.endsWith("is-a-linux-user.org") || hostLow.endsWith("is-a-musician.com") || hostLow.endsWith("is-a-nurse.com") || hostLow.endsWith("is-a-painter.com") || hostLow.endsWith("is-a-player.com") || hostLow.endsWith("is-a-rockstar.com") || hostLow.endsWith("is-a-student.com") || hostLow.endsWith("is-a-teacher.com") || hostLow.endsWith("is-a-techie.com") || hostLow.endsWith("natappfree.cc") || hostLow.endsWith("natapp.cc") || hostLow.endsWith("cpolar.cn") || hostLow.endsWith("cpolar.top") || hostLow.endsWith("telebit.io") || hostLow.endsWith("inlets.dev") || hostLow.endsWith("dyndns-at-work.com") || hostLow.endsWith("dyndns-blog.com") || hostLow.endsWith("dyndns-free.com") || hostLow.endsWith("dyndns-mail.com") || hostLow.endsWith("dyndns-pics.com") || hostLow.endsWith("dyndns-web.com") || hostLow.endsWith("dyndns-wiki.com") || hostLow.endsWith("endofinternet.com") || hostLow.endsWith("endofinternet.net") || hostLow.endsWith("endofinternet.org") || hostLow.endsWith("game-host.org") || hostLow.endsWith("getmyip.com") || hostLow.endsWith("cable-modem.org") || hostLow.endsWith("dynalias.net") || hostLow.endsWith("dynalias.org") || hostLow.endsWith("ngrok.dev") || hostLow.endsWith("socketxp.com") || hostLow.endsWith("publicvm.com") || hostLow.endsWith("rbndr.us") || hostLow.endsWith("rebind.network") || hostLow.endsWith("forwardhq.com") || hostLow.endsWith("ddnss.eu") || hostLow.endsWith("ddnss.org") || hostLow.endsWith("ddnss.at") || hostLow.endsWith("ddnss.nl") || hostLow.endsWith("ddnss.be") || hostLow.endsWith("ddnss.fr") || hostLow.endsWith("ddnss.pl") || hostLow.endsWith("ddnss.dk") || hostLow.endsWith("ddnss.lu") || hostLow.endsWith("ddnss.li") || hostLow.endsWith("myddnss.de") || hostLow.endsWith("ddnss24.de") || hostLow.endsWith("dyndns1.de") || hostLow.endsWith("home-webserver.de") || hostLow.endsWith("myhome-server.de") || hostLow.endsWith("dyn-ip24.de") || hostLow.endsWith("dynip24.eu") || hostLow.endsWith("dyn-ip24.eu") || hostLow.endsWith("dynu.net") || hostLow.endsWith("playit.gg") || hostLow.endsWith("playit.plus") || hostLow.endsWith("joinmc.link") || hostLow.endsWith("tunnl.gg") || hostLow.endsWith("pyjam.as") || hostLow.endsWith("xip.io") || hostLow.endsWith("dyndns.com") || hostLow.endsWith("dyndns.net") || hostLow.endsWith("jumpingcrab.com") || hostLow.endsWith("giize.com") || hostLow.endsWith("gleeze.com") || hostLow.endsWith("srv.us") || hostLow.endsWith("dsmynas.com") || hostLow.endsWith("dsmynas.net") || hostLow.endsWith("dsmynas.org") || hostLow.endsWith("dsweb.me") || hostLow.endsWith("dshost.me") || hostLow.endsWith("keenetic.name") || hostLow.endsWith("rt3.io") || hostLow.endsWith("yoics.net") || hostLow.endsWith("at-band-camp.net") || hostLow.endsWith("barrel-of-knowledge.info") || hostLow.endsWith("better-than.tv") || hostLow.endsWith("blogdns.com") || hostLow.endsWith("blogdns.net") || hostLow.endsWith("blogdns.org") || hostLow.endsWith("blogsite.org") || hostLow.endsWith("boldlygoingnowhere.org") || hostLow.endsWith("broke-it.net") || hostLow.endsWith("buyshouses.net") || hostLow.endsWith("does-it.net") || hostLow.endsWith("doesntexist.com") || hostLow.endsWith("doesntexist.org") || hostLow.endsWith("dontexist.com") || hostLow.endsWith("dontexist.net") || hostLow.endsWith("dontexist.org") || hostLow.endsWith("doomdns.org") || hostLow.endsWith("dvrdns.org") || hostLow.endsWith("dyndns-ip.com") || hostLow.endsWith("dyndns-work.com") || hostLow.endsWith("endoftheinternet.org") || hostLow.endsWith("est-a-la-maison.com") || hostLow.endsWith("est-le-patron.com") || hostLow.endsWith("est-mon-blogueur.com") || hostLow.endsWith("for-better.biz") || hostLow.endsWith("for-more.biz") || hostLow.endsWith("for-our.info") || hostLow.endsWith("for-some.biz") || hostLow.endsWith("ftpaccess.cc") || hostLow.endsWith("game-server.cc") || hostLow.endsWith("gets-it.net") || hostLow.endsWith("groks-the.info") || hostLow.endsWith("groks-this.info") || hostLow.endsWith("ham-radio-op.net") || hostLow.endsWith("here-for-more.info") || hostLow.endsWith("iamallama.com") || hostLow.endsWith("accesscam.org") || hostLow.endsWith("camdvr.org") || hostLow.endsWith("casacam.net") || hostLow.endsWith("linkpc.net") || hostLow.endsWith("myddns.me") || hostLow.endsWith("gotdns.ch") || hostLow.endsWith("packetriot.net") || hostLow.endsWith("is-a-bruinsfan.org") || hostLow.endsWith("is-a-bulls-fan.com") || hostLow.endsWith("is-a-caterer.com") || hostLow.endsWith("is-a-celticsfan.org") || hostLow.endsWith("is-a-designer.com") || hostLow.endsWith("is-a-doctor.com") || hostLow.endsWith("is-a-financialadvisor.com") || hostLow.endsWith("is-a-hunter.com") || hostLow.endsWith("is-a-landscaper.com") || hostLow.endsWith("is-a-lawyer.com") || hostLow.endsWith("is-a-nascarfan.com") || hostLow.endsWith("is-a-patsfan.org") || hostLow.endsWith("is-a-personaltrainer.com") || hostLow.endsWith("is-a-photographer.com") || hostLow.endsWith("is-a-republican.com") || hostLow.endsWith("is-a-socialist.com") || hostLow.endsWith("is-a-soxfan.org") || hostLow.endsWith("is-a-therapist.com") || hostLow.endsWith("merseine.nu") || hostLow.endsWith("shacknet.nu") || hostLow.endsWith("thruhere.net") || hostLow.endsWith("worse-than.tv") || hostLow.endsWith("app.github.dev") || hostLow.endsWith("gitpod.io") || hostLow.endsWith("replit.dev") || hostLow.endsWith("dns.army") || hostLow.endsWith("dns.navy") || hostLow.endsWith("v6.army") || hostLow.endsWith("v6.navy") || hostLow.endsWith("v6.rocks") || hostLow.endsWith("barrell-of-knowledge.info") || hostLow.endsWith("cechire.com") || hostLow.endsWith("dnsdojo.net") || hostLow.endsWith("dnsdojo.org") || hostLow.endsWith("for-the.biz") || hostLow.endsWith("forgot.her.name") || hostLow.endsWith("forgot.his.name") || hostLow.endsWith("from-me.org") || hostLow.endsWith("fuettertdasnetz.de") || hostLow.endsWith("in-the-band.net") || hostLow.endsWith("is-a-anarchist.com") || hostLow.endsWith("is-a-blogger.com") || hostLow.endsWith("is-a-bookkeeper.com") || hostLow.endsWith("is-a-candidate.org") || hostLow.endsWith("is-a-chef.net") || hostLow.endsWith("is-a-chef.org") || hostLow.endsWith("is-a-conservative.com") || hostLow.endsWith("is-a-cpa.com") || hostLow.endsWith("is-a-cubicle-slave.com") || hostLow.endsWith("is-a-democrat.com") || hostLow.endsWith("is-a-green.com") || hostLow.endsWith("is-a-hard-worker.com") || hostLow.endsWith("is-a-liberal.com") || hostLow.endsWith("is-a-libertarian.com") || hostLow.endsWith("is-a-llama.com") || hostLow.endsWith("is-an-accountant.com") || hostLow.endsWith("is-an-actor.com") || hostLow.endsWith("is-an-actress.com") || hostLow.endsWith("is-an-anarchist.com") || hostLow.endsWith("is-an-artist.com") || hostLow.endsWith("is-an-engineer.com") || hostLow.endsWith("is-an-entertainer.com") || hostLow.endsWith("is-by.us") || hostLow.endsWith("is-certified.com") || hostLow.endsWith("is-found.org") || hostLow.endsWith("is-gone.com") || hostLow.endsWith("is-into-anime.com") || hostLow.endsWith("is-into-cars.com") || hostLow.endsWith("is-into-cartoons.com") || hostLow.endsWith("is-into-games.com") || hostLow.endsWith("is-leet.com") || hostLow.endsWith("is-lost.org") || hostLow.endsWith("is-not-certified.com") || hostLow.endsWith("is-saved.org") || hostLow.endsWith("is-slick.com") || hostLow.endsWith("is-uberleet.com") || hostLow.endsWith("is-very-bad.org") || hostLow.endsWith("is-very-evil.org") || hostLow.endsWith("is-very-good.org") || hostLow.endsWith("is-very-nice.org") || hostLow.endsWith("is-very-sweet.org") || hostLow.endsWith("is-with-theband.com") || hostLow.endsWith("isa-geek.com") || hostLow.endsWith("isa-geek.net") || hostLow.endsWith("isa-geek.org") || hostLow.endsWith("isa-hockeynut.com") || hostLow.endsWith("issmarterthanyou.com") || hostLow.endsWith("isteingeek.de") || hostLow.endsWith("istmein.de") || hostLow.endsWith("kicks-ass.org") || hostLow.endsWith("knowsitall.info") || hostLow.endsWith("land-4-sale.us") || hostLow.endsWith("lebtimnetz.de") || hostLow.endsWith("leitungsen.de") || hostLow.endsWith("likes-pie.com") || hostLow.endsWith("likescandy.com") || hostLow.endsWith("merseine.com") || hostLow.endsWith("merseine.org") || hostLow.endsWith("misconfused.org") || hostLow.endsWith("mypets.ws") || hostLow.endsWith("myphotos.cc") || hostLow.endsWith("neat-url.com") || hostLow.endsWith("office-on-the.net") || hostLow.endsWith("on-the-web.tv") || hostLow.endsWith("readmyblog.org") || hostLow.endsWith("remotecam.nu") || hostLow.endsWith("saves-the-whales.com") || hostLow.endsWith("scrapper-site.net") || hostLow.endsWith("scrapping.cc") || hostLow.endsWith("selfip.biz") || hostLow.endsWith("selfip.info") || hostLow.endsWith("sells-for-less.com") || hostLow.endsWith("sells-for-u.com") || hostLow.endsWith("sells-it.net") || hostLow.endsWith("sellsyourhome.org") || hostLow.endsWith("serveftp.net") || hostLow.endsWith("shacknet.biz") || hostLow.endsWith("shacknet.us") || hostLow.endsWith("shaqnet.nu") || hostLow.endsWith("simple-url.com") || hostLow.endsWith("space-to-rent.com") || hostLow.endsWith("stuff-4-sale.org") || hostLow.endsWith("stuff-4-sale.us") || hostLow.endsWith("teaches-yoga.com") || hostLow.endsWith("traeumtgerade.de") || hostLow.endsWith("webhop.info") || hostLow.endsWith("webhop.org") || hostLow.endsWith("writesthisblog.com") || hostLow.endsWith("from-ak.com") || hostLow.endsWith("from-al.com") || hostLow.endsWith("from-ar.com") || hostLow.endsWith("from-ca.com") || hostLow.endsWith("from-ct.com") || hostLow.endsWith("from-dc.com") || hostLow.endsWith("from-de.com") || hostLow.endsWith("from-fl.com") || hostLow.endsWith("from-ga.com") || hostLow.endsWith("from-hi.com") || hostLow.endsWith("from-ia.com") || hostLow.endsWith("from-id.com") || hostLow.endsWith("from-il.com") || hostLow.endsWith("from-in.com") || hostLow.endsWith("from-ks.com") || hostLow.endsWith("from-ky.com") || hostLow.endsWith("from-ma.com") || hostLow.endsWith("from-md.com") || hostLow.endsWith("from-mi.com") || hostLow.endsWith("from-mn.com") || hostLow.endsWith("from-mo.com") || hostLow.endsWith("from-ms.com") || hostLow.endsWith("from-mt.com") || hostLow.endsWith("from-nc.com") || hostLow.endsWith("from-nd.com") || hostLow.endsWith("from-ne.com") || hostLow.endsWith("from-nh.com") || hostLow.endsWith("from-nj.com") || hostLow.endsWith("from-nm.com") || hostLow.endsWith("from-nv.com") || hostLow.endsWith("from-oh.com") || hostLow.endsWith("from-ok.com") || hostLow.endsWith("from-on.com") || hostLow.endsWith("from-pa.com") || hostLow.endsWith("from-pr.com") || hostLow.endsWith("from-ri.com") || hostLow.endsWith("from-sc.com") || hostLow.endsWith("from-sd.com") || hostLow.endsWith("from-tn.com") || hostLow.endsWith("from-tx.com") || hostLow.endsWith("from-ut.com") || hostLow.endsWith("from-va.com") || hostLow.endsWith("from-vt.com") || hostLow.endsWith("from-wa.com") || hostLow.endsWith("from-wi.com") || hostLow.endsWith("from-wv.com") || hostLow.endsWith("from-wy.com") || hostLow.endsWith("from-az.net") || hostLow.endsWith("from-co.net") || hostLow.endsWith("from-la.net") || hostLow.endsWith("from-ny.net") || hostLow.startsWith("192.168.") || hostLow.startsWith("10.") || hostLow.startsWith("127.") ||
            listOf(".local", ".localdomain", ".private", ".router", ".home.arpa", ".internal", ".onion", ".invalid", ".test", ".example", ".lan", ".home", ".corp", ".intranet", ".alt")
                .any { hostLow.endsWith(it) }) return false
        val labels = host.split(".")
        if (labels.any { it.length > 63 }) return false
        if (labels.size != 4 && labels.last().all { it in '0'..'9' }) return false
        if (labels.any { it.isBlank() || it.startsWith("-") || it.endsWith("-") ||
                it.any { c -> (!c.isLetterOrDigit() && c != '-') || (c.isDigit() && c !in '0'..'9') } }) return false
        if (labels.any { it.lowercase(Locale.ROOT).startsWith("0x") }) return false
        if (hostLow.contains("127.0.0.1") || hostLow.contains("127-0-0-1") || hostLow.contains(".192.168.") || hostLow.contains("192-168-") || hostLow.contains(".10.") || hostLow.contains("172.16.") || hostLow.contains("172.17.") || hostLow.contains("172.18.") || hostLow.contains("172.19.") || hostLow.contains("172.2") || hostLow.contains("172.3") || hostLow.contains("169.254.") || hostLow.contains("172-16-") || hostLow.contains("169-254-") || hostLow.contains("100.64.") || hostLow.contains("100-64-") || hostLow.contains("198.18.") || hostLow.contains("10-0-") || hostLow.contains("172-2") || hostLow.contains("172-3") || hostLow.contains(".127.") || hostLow.contains("127-0-") || hostLow.contains(".100.") || hostLow.contains("198.19.") || hostLow.contains(".0.0.0") || hostLow.contains(".224.") || hostLow.contains("172-17-") || hostLow.contains("172-18-") || hostLow.contains("172-19-") || hostLow.contains("100-100-") || hostLow.contains("198-19-") || hostLow.contains("224-0-") || hostLow.contains("2130706433") || hostLow.contains("167772161") || hostLow.contains("2851995649") || hostLow.contains("1681915905") || hostLow.contains("3323068417") || hostLow.contains("3758096385") || hostLow.contains("7f.0.0.") || hostLow.contains("c0.a8.") || hostLow.contains("a9.fe.") || hostLow.contains("ac.11.") || hostLow.contains("0a.") || hostLow.contains("017700000001") || hostLow.contains("7f-0-0-") || hostLow.contains("100-65-") || hostLow.contains("198-18-") || hostLow.contains("225-0-") || hostLow.contains("100-66-") || hostLow.contains("2886729729") || hostLow.contains("3232235521") || hostLow.contains("0177.0") || hostLow.contains("0177-0") || hostLow.contains(".nip.io") || hostLow.contains(".sslip.io")) return false
        if (labels.size >= 4 && labels.take(4).all { it.all { c -> c.isDigit() } }) {
            if (labels.any { it.length > 1 && it.startsWith("0") }) return false
            if (labels.all { it.all { c -> c.isDigit() } } && labels.size != 4) return false
            val octets = labels.take(4).map { it.toIntOrNull() ?: return false }
            if (octets.any { it !in 0..255 }) return false
            if (octets[0] == 10 || octets[0] == 127 || octets[0] == 0 ||
                (octets[0] == 172 && octets[1] in 16..31) ||
                (octets[0] == 192 && octets[1] == 168) ||
                (octets[0] == 169 && octets[1] == 254) ||
                (octets[0] == 100 && octets[1] in 64..127) || (octets[0] == 198 && octets[1] in 18..19) || (octets[0] == 192 && octets[1] == 0) || (octets[0] == 192 && octets[1] == 2) || (octets[0] == 198 && octets[1] == 51) || (octets[0] == 203 && octets[1] == 113) || octets[0] >= 224) return false
        }
        return true
    }

    private fun isPlayableUrl(url: String): Boolean {
        if (!validHttpUrl(url)) return false
        val u = url.lowercase(Locale.ROOT).replace("\\", "/")
        // ponytail: drop known placeholder/ad clips; extend if log shows other markers
        return !u.contains("deprecation") && !u.contains("placeholder") && !u.contains("anti_piracy") && !u.contains("antipiracy") && !u.contains("/ad/") &&
            !u.contains("macdn.aoneroom.com/other/") // ponytail: site 23s bumper; extend when CDN path changes
    }

    override suspend fun loadLinks(
        data: String,
        isCasting: Boolean,
        subtitleCallback: (SubtitleFile) -> Unit,
        callback: (ExtractorLink) -> Unit,
    ): Boolean {
        val parts = data.split("|")
        val id = parts[0]
        // Sanitize: season*10000 below must never overflow Int.
        val season = (parts.getOrNull(1)?.toIntOrNull() ?: 0).coerceIn(0, 100)
        val episode = (parts.getOrNull(2)?.toIntOrNull() ?: 0).coerceIn(0, 10000)
        var found = false
        val seenLinks = mutableSetOf<String>()
        // Signed (Cookie) variants dedup separately: the same URL first
        // seen plain must not block the signed copy that actually plays.
        val seenSignedLinks = mutableSetOf<Pair<String, String>>()
        val seenSignedUrls = mutableSetOf<String>()
        val seenSubs = mutableSetOf<List<String>>()
        // sid -> dub language name, so stream links say which audio they carry.
        val dubLabels = mutableMapOf<String, String>()
        fun dubTag(sid: String) = dubLabels[sid]?.let { " ($it)" } ?: ""

        var captionBudget = 60
        var captionScanned = 0
        val captionSeenAll = mutableSetOf<Pair<String, String>>()
        val captionLinkSeen = mutableSetOf<Pair<String, String>>()
        val captionTried = mutableSetOf<List<String>>()
        suspend fun collectFromPlayInfo(sid: String, se: Int, ep: Int) {
            val play = dataOfOrNull("/wefeed-mobile-bff/subject-api/play-info?subjectId=${Uri.encode(sid)}&se=$se&ep=$ep") ?: return
            val streams = ((play.optJSONArray("streams")?.objects() ?: emptyList()) +
                (play.optJSONObject("data")?.optJSONArray("streams")?.objects() ?: emptyList()))
                .filter { isPlayableUrl(it.optString("url")) }.sortedByDescending { qualityOf(it.optString("resolutions")) }.distinctBy { listOf(it.optString("url"), it.optString("signCookie").takeIf { c -> c.isNotBlank() && !c.let { v -> v.equals("null", true) || v.equals("undefined", true) } && c.length <= 4096 && c.all { ch -> ch.code == 9 || ch.code in 32..126 } } ?: "") }.take(2000).groupBy { listOf(it.optString("url"), it.optString("signCookie").takeIf { c -> c.isNotBlank() && !c.let { v -> v.equals("null", true) || v.equals("undefined", true) } && c.length <= 4096 && c.all { ch -> ch.code == 9 || ch.code in 32..126 } } ?: "") }
                .values.map { group ->
                    val best = group.maxBy { st ->
                        qualityOf(st.optString("resolutions"))
                    }
                    val ids = group.map { it.optString("id") }.filter { it.isNotBlank() && it.length <= 200 }.distinct().take(3)
                    if ((best.optString("id").isBlank() || best.optString("id").length > 200) && ids.isNotEmpty())
                        best.put("id", ids.first())
                    best.put("_altIds", ids.joinToString("\u0001"))
                    best
                }
            var streamCount = 0
            streams.forEach { stream ->
                if (streamCount >= 30 && captionBudget <= 0) return@forEach
                val link = stream.optString("url").takeIf { isPlayableUrl(it) }
                var sentFresh = false
                if (link != null) {
                    val quality = qualityOf(stream.optString("resolutions"))
                    val cookie = stream.optString("signCookie").takeIf { !it.let { v -> v.equals("null", true) || v.equals("undefined", true) } && it.length <= 4096 && it.all { c -> c.code == 9 || c.code in 32..126 } } ?: ""
                    val fresh = streamCount < 30 && (if (cookie.isNotBlank()) seenSignedLinks.add(link to cookie)
                        else link !in seenSignedUrls && seenLinks.add(link))
                    if (fresh) {
                        if (cookie.isNotBlank()) seenSignedUrls += link
                        sentFresh = true
                        streamCount++
                        callback(newSignedStream(link, quality, cookie, dubTag(sid)))
                        found = true
                    }
                }
                val streamId = stream.optString("id").takeIf { it.length <= 200 } ?: ""
                val alreadySent = link != null && (link in seenLinks || link in seenSignedUrls)
                val captionWorthy = (sentFresh || alreadySent) && link != null
                val captionIds = (listOf(streamId) + stream.optString("_altIds").split("\u0001")).filter { it.isNotBlank() }.distinct()
                if (link != null) for (streamId in captionIds) {
                if (captionWorthy && captionBudget > 0 &&
                    seenSubs.size < 500 && captionScanned < 5000 &&
                    (sid to streamId) !in captionSeenAll &&
                    (sid to link!!) !in captionLinkSeen &&
                    captionTried.add(listOf(sid, streamId, link!!))) {
                    captionBudget--
                    // takeIf isNotEmpty: an empty array is "no captions
                    // here", not a reason to skip the fallback endpoints.
                    (dataOfOrNull("/wefeed-mobile-bff/subject-api/get-stream-captions?subjectId=${Uri.encode(sid)}&streamId=${Uri.encode(streamId)}")
                        ?.optJSONArray("extCaptions")?.objects(500).orEmpty() +
                        dataOfOrNull("/wefeed-mobile-bff/subject-api/get-ext-captions?subjectId=${Uri.encode(sid)}&resourceId=${Uri.encode(streamId)}")
                            ?.optJSONArray("extCaptions")?.objects(500).orEmpty() +
                        dataOfOrNull("/wefeed-mobile-bff/subject-api/get-ext-captions?subjectId=${Uri.encode(sid)}&resourceId=${Uri.encode(streamId)}&episode=$ep")
                            ?.optJSONArray("extCaptions")?.objects(500).orEmpty()).also { caps ->
                            if (caps.any { val u = it.optString("url"); val lg = it.optString("language").trim().take(100).ifBlank { it.optString("lanName").trim().take(100) }.ifBlank { it.optString("lan").trim().take(100) }.ifBlank { "Unknown" }; isPlayableUrl(u) && listOf(u, lg) !in seenSubs }) {
                                captionLinkSeen.add(sid to link)
                                captionSeenAll.add(sid to streamId)
                            }
                        }
                        .forEach { if (++captionScanned <= 5000) captionCallback(it, subtitleCallback, seenSubs) }
                }
                if ((sid to link!!) in captionLinkSeen) break
                }
            }
        }

        // 1. Movies (and some series) expose ready-made files here.
        var detail = dataOfOrNull("/wefeed-mobile-bff/subject-api/get?subjectId=${Uri.encode(id)}")
        fun usableDetectors(o: JSONObject?): Boolean {
            var scanned = 0
            for (d in o?.optJSONArray("resourceDetectors")?.objects() ?: emptyList()) {
                if (episode == 0 && isPlayableUrl(d.optString("downloadUrl"))) return true
                for (res in d.optJSONArray("resolutionList")?.objects() ?: emptyList()) {
                    if (++scanned > 20000) return false
                    val resEp = (res.optInt("episode", 0).takeIf { it > 0 } ?: res.optInt("ep", 0))
                    val resSe = res.optInt("se", 0)
                    val wanted = listOf(episode, season * 100 + episode, season * 10000 + episode)
                    if ((episode == 0 || resEp == 0 || resEp in wanted) &&
                        (episode == 0 || resSe == 0 || resSe == season) &&
                        (isPlayableUrl(res.optString("resourceLink")) || isPlayableUrl(res.optString("url"))))
                        return true
                }
            }
            return false
        }
        fun usableDetailPath(o: JSONObject?): Boolean {
            val seg = o?.optString("detailUrl").orEmpty()
                .substringBefore("?").substringBefore("#").trimEnd('/').substringAfterLast("/")
            return seg.isNotBlank() && !seg.let { v -> v.equals("null", true) || v.equals("undefined", true) } && seg.length <= 500
        }
        run {
            // Always merge detail=1 (parity with load): dubs can be split
            // across the two responses. Merge, don't replace.
            dataOfOrNull("/wefeed-mobile-bff/subject-api/get?subjectId=${Uri.encode(id)}&detail=1")
                ?.let { alt ->
                    val cur = detail
                    detail = if (cur == null) alt else {
                        if (usableDetailPath(alt))
                            cur.put("detailUrl", alt.optString("detailUrl"))
                        val mergedDet = org.json.JSONArray()
                        val detSeen = mutableSetOf<Long>()
                        listOf(alt, cur).forEach { src ->
                            src.optJSONArray("resourceDetectors")?.objects()?.forEach {
                                fun canonOf(v: Any?): String = when (v) {
                                    is JSONObject -> v.keys().asSequence().sorted().joinToString("|", "{", "}") { k -> "$k=${canonOf(v.opt(k))}" }
                                    is JSONArray -> (0 until v.length()).joinToString("|", "[", "]") { i -> canonOf(v.opt(i)) }
                                    else -> v.toString()
                                }
                                val canon = canonOf(it)
                                if (detSeen.add(canon.hashCode().toLong() shl 32 or (canon.length.toLong() and 0xffffffffL))) mergedDet.put(it)
                            }
                        }
                        if (mergedDet.length() > 0) cur.put("resourceDetectors", mergedDet)
                        if (alt.optJSONArray("dubs")?.objects()?.isNotEmpty() == true) {
                            val bySid = linkedMapOf<String, JSONObject>()
                            listOf(cur, alt).forEach { src ->
                                src.optJSONArray("dubs")?.objects()?.forEach { d ->
                                    val ds = cleanId(d.optString("subjectId")) ?: return@forEach
                                    val old = bySid[ds]
                                    bySid[ds] = if (old == null) d else old.apply {
                                        if (optString("lanName").isBlank() && d.optString("lanName").isNotBlank())
                                            put("lanName", d.optString("lanName"))
                                        if (d.optBoolean("original")) put("original", true)
                                    }
                                }
                            }
                            if (bySid.isNotEmpty()) {
                                val merged = org.json.JSONArray()
                                bySid.values.forEach { merged.put(it) }
                                cur.put("dubs", merged)
                            }
                        }
                        cur
                    }
                }
        }
        // Dub labels first: webPlay/detector links below use them too.
        val resourceSids = linkedSetOf(id)
        val originalResourceSids = mutableSetOf<String>()
        detail?.optJSONArray("dubs")?.objects()?.sortedByDescending { it.optBoolean("original") }?.forEach { dub ->
            val sid = cleanId(dub.optString("subjectId")) ?: return@forEach
            if (sid !in resourceSids && resourceSids.size < 8)
                resourceSids += sid
            if (sid in resourceSids) {
                if (dub.optBoolean("original")) {
                    originalResourceSids += sid
                    dubLabels[sid] = dub.optString("lanName").trim().take(100).takeIf { !it.let { v -> v.equals("null", true) || v.equals("undefined", true) } }.orEmpty()
                        .takeIf { it.isNotBlank() } ?: "Original"
                } else if (sid !in originalResourceSids && (sid !in dubLabels || dubLabels[sid] == "Original")) {
                    dub.optString("lanName").trim().take(100).takeIf { !it.let { v -> v.equals("null", true) || v.equals("undefined", true) } }.orEmpty().takeIf { it.isNotBlank() }?.let { dubLabels[sid] = it }
                }
            }
        }
        val detailPath = detail?.optString("detailUrl").orEmpty()
            .substringBefore("?").substringBefore("#").trimEnd('/').substringAfterLast("/")
            .takeIf { it.length <= 500 && !it.let { v -> v.equals("null", true) || v.equals("undefined", true) } } ?: ""
        if (season > 0 && episode > 0 && detailPath.isNotBlank()) {
            var webCount = 0
            webPlay(id, season, episode, detailPath)?.optJSONArray("streams")?.objects()
                ?.filter { isPlayableUrl(it.optString("url")) }?.sortedByDescending { qualityOf(it.optString("resolutions")) }?.distinctBy { listOf(it.optString("url"), it.optString("signCookie").takeIf { c -> c.isNotBlank() && !c.let { v -> v.equals("null", true) || v.equals("undefined", true) } && c.length <= 4096 && c.all { ch -> ch.code == 9 || ch.code in 32..126 } } ?: "") }?.take(2000)?.groupBy { listOf(it.optString("url"), it.optString("signCookie").takeIf { c -> c.isNotBlank() && !c.let { v -> v.equals("null", true) || v.equals("undefined", true) } && c.length <= 4096 && c.all { ch -> ch.code == 9 || ch.code in 32..126 } } ?: "") }
                ?.values?.map { g -> g.maxBy { st -> qualityOf(st.optString("resolutions")) } }
                ?.forEach { stream ->
                if (webCount >= 30) return@forEach
                val link = stream.optString("url").takeIf { isPlayableUrl(it) } ?: return@forEach
                // One file, one label: the highest listed resolution. Sending
                // the same URL once per resolution only fakes quality choices.
                val quality = qualityOf(stream.optString("resolutions"))
                // series H5 CDN needs movie-box.co Referer; api6 mobile CDN rejects it
                val webCookieKey = stream.optString("signCookie").takeIf { it.isNotBlank() && !it.let { v -> v.equals("null", true) || v.equals("undefined", true) } && it.length <= 4096 && it.all { c -> c.code == 9 || c.code in 32..126 } } ?: ""
                if (if (webCookieKey.isNotBlank()) seenSignedLinks.add(link to webCookieKey) else link !in seenSignedUrls && seenLinks.add(link)) {
                    if (webCookieKey.isNotBlank()) seenSignedUrls += link
                    webCount++
                    val webCookie = stream.optString("signCookie").takeIf { it.isNotBlank() && !it.let { v -> v.equals("null", true) || v.equals("undefined", true) } && it.length <= 4096 && it.all { c -> c.code == 9 || c.code in 32..126 } }
                    val webHeaders = if (webCookie != null) mapOf("Referer" to "$WEB_HOST/", "Cookie" to webCookie) else mapOf("Referer" to "$WEB_HOST/")
                    callback(newVideoLink(link, quality, webHeaders, dubTag(id)))
                    found = true
                }
            }
        }

        var detectorLinks = 0
        var detectorScanned = 0
        run detectorScan@{
        detail?.optJSONArray("resourceDetectors")?.objects()?.forEach { detector ->
            if (detectorLinks >= 2500 || detectorScanned >= 20000) return@detectorScan
            detector.optJSONArray("resolutionList")?.objects()?.forEach { res ->
                if (detectorLinks >= 2500 || ++detectorScanned > 20000) return@detectorScan
                val resEpisode = (res.optInt("episode", 0).takeIf { it > 0 } ?: res.optInt("ep", 0))
                val resSeason = res.optInt("se", 0)
                // Episode may be plain (5), season*100+ep (205) or
                // season*10000+ep (20005); 0 means unknown.
                val wantedEp = listOf(episode, season * 100 + episode, season * 10000 + episode)
                if (episode > 0 && resEpisode != 0 && resEpisode !in wantedEp) return@forEach
                if (episode > 0 && resSeason != 0 && resSeason != season) return@forEach
                val link = res.optString("resourceLink").takeIf { isPlayableUrl(it) }
                    ?: res.optString("url").takeIf { isPlayableUrl(it) } ?: return@forEach
                if (detectorLinks < 2500 && link !in seenSignedUrls && seenLinks.add(link)) {
                    detectorLinks++
                    callback(newVideoLink(link, qualityOf(res.optString("resolution")).takeIf { it > 0 } ?: qualityOf(detector.optString("resolution")), dub = dubTag(id)))
                    found = true
                }
            }
            // No episode info on downloadUrl: only trust it for movies,
            // otherwise it can be a different episode's file.
            val direct = if (episode == 0 && detectorLinks < 2500) detector.optString("downloadUrl").takeIf { isPlayableUrl(it) } else null
            if (direct != null && detectorLinks < 2500 && direct !in seenSignedUrls && seenLinks.add(direct)) {
                detectorLinks++
                callback(newVideoLink(direct, qualityOf(detector.optString("resolution")), dub = dubTag(id)))
                found = true
            }
        }
        }

        // 2. Per-episode resources.
        for (sid in resourceSids) {
            val list = mutableListOf<JSONObject>()
            var resPage = 1
            while (resPage <= 10 && list.size < 10000) {
                val resData = dataOfOrNull("/wefeed-mobile-bff/subject-api/resource?subjectId=${Uri.encode(sid)}&se=$season&ep=$episode&page=$resPage") ?: break
                list += resData.optJSONArray("list")?.objects().orEmpty().take(10000 - list.size)
                if (resData.optJSONObject("pager")?.optBoolean("hasMore", false) != true) break
                resPage++
            }
            val wanted = listOf(season * 10000 + episode, season * 100 + episode, episode)
            // Unknown episode (0) is acceptable; a different episode is not.
            // Never fall back to the whole list: that plays the wrong episode.
            val chosen = if (episode == 0) list
                else list.filter {
                    val e = (it.optInt("episode", 0).takeIf { it > 0 } ?: it.optInt("ep", 0))
                    val itemSe = it.optInt("se", 0)
                    (e == 0 || e in wanted) && (itemSe == 0 || itemSe == season)
                }
            var resourceCount = 0
            chosen.forEach { item ->
                // Captions count even when this item's link is a
                // placeholder or the link cap is already full.
                if (seenSubs.size < 500 && captionScanned < 5000) item.optJSONArray("extCaptions")?.objects(500)?.forEach { if (++captionScanned <= 5000) captionCallback(it, subtitleCallback, seenSubs) }
                if (resourceCount >= 100) return@forEach
                val link = item.optString("resourceLink").takeIf { isPlayableUrl(it) }
                    ?: item.optString("url").takeIf { isPlayableUrl(it) } ?: return@forEach
                if (link !in seenSignedUrls && seenLinks.add(link)) {
                    resourceCount++
                    callback(newVideoLink(link, qualityOf(item.optString("resolution")), dub = dubTag(sid)))
                    found = true
                }
            }
        }

        // 3. Signed streams (dubs/lang variants included).
        for (sid in resourceSids) {
            collectFromPlayInfo(sid, season, episode)
        }

        if (!found) {
            val hasDetail = detail != null
            val detCount = detail?.optJSONArray("resourceDetectors")?.length() ?: 0
            throw Exception("MovieBoxHD tidak ada link: id=$id se=$season ep=$episode detail=$hasDetail det=$detCount")
        }
        return true
    }

    private suspend fun captionCallback(
        caption: JSONObject,
        subtitleCallback: (SubtitleFile) -> Unit,
        seenSubs: MutableSet<List<String>> = mutableSetOf(),
    ) {
        if (seenSubs.size >= 500) return
        val url = caption.optString("url").takeIf { isPlayableUrl(it) } ?: return
        val lang = caption.optString("language").trim().take(100)
            .ifBlank { caption.optString("lanName").trim().take(100) }
            .ifBlank { caption.optString("lan").trim().take(100) }
            .ifBlank { "Unknown" }
        if (!seenSubs.add(listOf(url, lang))) return
        subtitleCallback(newSubtitleFile(lang, url))
    }

    private fun linkTypeOf(url: String, infer: Boolean = false): ExtractorLinkType? {
        // Path only, case-insensitive: query strings must not fake a type.
        val path = url.substringBefore("?").substringBefore("#").lowercase(Locale.ROOT)
        return when {
            path.endsWith(".mpd") -> ExtractorLinkType.DASH
            path.endsWith(".m3u8") -> ExtractorLinkType.M3U8
            path.endsWith(".mp4") || path.endsWith(".mkv") -> ExtractorLinkType.VIDEO
            infer -> INFER_TYPE
            else -> ExtractorLinkType.VIDEO
        }
    }

    private suspend fun newVideoLink(url: String, quality: Int, headers: Map<String, String> = emptyMap(), dub: String = "") = newExtractorLink(
        source = name,
        name = "$name ${if (quality in 1..4320) "${quality}p" else "auto"}$dub",
        url = url,
        type = linkTypeOf(url, infer = true),
    ) {
        // api6 CDN 429s with Referer; H5 series CDN requires movie-box.co Referer.
        this.quality = if (quality in 1..4320) quality else Qualities.Unknown.value
        if (headers.isNotEmpty()) this.headers = headers
    }

    private suspend fun newSignedStream(url: String, quality: Int, signCookie: String, dub: String = "") = newExtractorLink(
        source = name,
        name = "$name stream ${if (quality in 1..4320) "${quality}p" else "auto"}$dub".trim(),
        url = url,
        type = linkTypeOf(url, infer = true),
    ) {
        this.quality = if (quality in 1..4320) quality else Qualities.Unknown.value
        if (signCookie.isNotBlank()) this.headers = mapOf("Cookie" to signCookie)
    }
}
