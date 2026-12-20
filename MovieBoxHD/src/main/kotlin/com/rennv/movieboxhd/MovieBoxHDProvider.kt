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
    // Android 6 (STB B860H) trust store lacks Amazon Root CA 1-4, which
    // sign the *.aoneroom.com / movie-box.co certificates: every request
    // died with "Trust anchor for certification path not found". Bundle
    // those public roots (amazontrust.com, fingerprints verified) and
    // try them only when the system store rejects the chain. Hostname
    // verification stays OkHttp's default; nothing is bypassed.
    private val http: com.lagradost.nicehttp.Requests by lazy {
        val bundled = java.security.KeyStore.getInstance(java.security.KeyStore.getDefaultType()).apply {
            load(null, null)
            val cf = java.security.cert.CertificateFactory.getInstance("X.509")
            AMAZON_ROOTS.byteInputStream().use { input ->
                cf.generateCertificates(input).forEachIndexed { i, cert ->
                    setCertificateEntry("amazon-root-$i", cert)
                }
            }
        }
        fun trustManager(ks: java.security.KeyStore?): javax.net.ssl.X509TrustManager {
            val f = javax.net.ssl.TrustManagerFactory.getInstance(
                javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm())
            f.init(ks)
            return f.trustManagers.filterIsInstance<javax.net.ssl.X509TrustManager>().first()
        }
        val system = trustManager(null)
        val extra = trustManager(bundled)
        val composite = object : javax.net.ssl.X509TrustManager {
            override fun checkClientTrusted(chain: Array<java.security.cert.X509Certificate>, authType: String) =
                system.checkClientTrusted(chain, authType)
            override fun checkServerTrusted(chain: Array<java.security.cert.X509Certificate>, authType: String) {
                try { system.checkServerTrusted(chain, authType) }
                catch (e: java.security.cert.CertificateException) { extra.checkServerTrusted(chain, authType) }
            }
            override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> =
                system.acceptedIssuers + extra.acceptedIssuers
        }
        val ssl = javax.net.ssl.SSLContext.getInstance("TLS").apply {
            init(null, arrayOf<javax.net.ssl.TrustManager>(composite), null)
        }
        com.lagradost.nicehttp.Requests(
            okhttp3.OkHttpClient.Builder().sslSocketFactory(ssl.socketFactory, composite).build())
    }


    companion object {
        private const val WEB_HOST = "https://movie-box.co"
        private const val AMAZON_ROOTS = """
-----BEGIN CERTIFICATE-----
MIIDQTCCAimgAwIBAgITBmyfz5m/jAo54vB4ikPmljZbyjANBgkqhkiG9w0BAQsF
ADA5MQswCQYDVQQGEwJVUzEPMA0GA1UEChMGQW1hem9uMRkwFwYDVQQDExBBbWF6
b24gUm9vdCBDQSAxMB4XDTE1MDUyNjAwMDAwMFoXDTM4MDExNzAwMDAwMFowOTEL
MAkGA1UEBhMCVVMxDzANBgNVBAoTBkFtYXpvbjEZMBcGA1UEAxMQQW1hem9uIFJv
b3QgQ0EgMTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALJ4gHHKeNXj
ca9HgFB0fW7Y14h29Jlo91ghYPl0hAEvrAIthtOgQ3pOsqTQNroBvo3bSMgHFzZM
9O6II8c+6zf1tRn4SWiw3te5djgdYZ6k/oI2peVKVuRF4fn9tBb6dNqcmzU5L/qw
IFAGbHrQgLKm+a/sRxmPUDgH3KKHOVj4utWp+UhnMJbulHheb4mjUcAwhmahRWa6
VOujw5H5SNz/0egwLX0tdHA114gk957EWW67c4cX8jJGKLhD+rcdqsq08p8kDi1L
93FcXmn/6pUCyziKrlA4b9v7LWIbxcceVOF34GfID5yHI9Y/QCB/IIDEgEw+OyQm
jgSubJrIqg0CAwEAAaNCMEAwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMC
AYYwHQYDVR0OBBYEFIQYzIU07LwMlJQuCFmcx7IQTgoIMA0GCSqGSIb3DQEBCwUA
A4IBAQCY8jdaQZChGsV2USggNiMOruYou6r4lK5IpDB/G/wkjUu0yKGX9rbxenDI
U5PMCCjjmCXPI6T53iHTfIUJrU6adTrCC2qJeHZERxhlbI1Bjjt/msv0tadQ1wUs
N+gDS63pYaACbvXy8MWy7Vu33PqUXHeeE6V/Uq2V8viTO96LXFvKWlJbYK8U90vv
o/ufQJVtMVT8QtPHRh8jrdkPSHCa2XV4cdFyQzR1bldZwgJcJmApzyMZFo6IQ6XU
5MsI+yMRQ+hDKXJioaldXgjUkK642M4UwtBV8ob2xJNDd2ZhwLnoQdeXeGADbkpy
rqXRfboQnoZsG4q5WTP468SQvvG5
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIFQTCCAymgAwIBAgITBmyf0pY1hp8KD+WGePhbJruKNzANBgkqhkiG9w0BAQwF
ADA5MQswCQYDVQQGEwJVUzEPMA0GA1UEChMGQW1hem9uMRkwFwYDVQQDExBBbWF6
b24gUm9vdCBDQSAyMB4XDTE1MDUyNjAwMDAwMFoXDTQwMDUyNjAwMDAwMFowOTEL
MAkGA1UEBhMCVVMxDzANBgNVBAoTBkFtYXpvbjEZMBcGA1UEAxMQQW1hem9uIFJv
b3QgQ0EgMjCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBAK2Wny2cSkxK
gXlRmeyKy2tgURO8TW0G/LAIjd0ZEGrHJgw12MBvIITplLGbhQPDW9tK6Mj4kHbZ
W0/jTOgGNk3Mmqw9DJArktQGGWCsN0R5hYGCrVo34A3MnaZMUnbqQ523BNFQ9lXg
1dKmSYXpN+nKfq5clU1Imj+uIFptiJXZNLhSGkOQsL9sBbm2eLfq0OQ6PBJTYv9K
8nu+NQWpEjTj82R0Yiw9AElaKP4yRLuH3WUnAnE72kr3H9rN9yFVkE8P7K6C4Z9r
2UXTu/Bfh+08LDmG2j/e7HJV63mjrdvdfLC6HM783k81ds8P+HgfajZRRidhW+me
z/CiVX18JYpvL7TFz4QuK/0NURBs+18bvBt+xa47mAExkv8LV/SasrlX6avvDXbR
8O70zoan4G7ptGmh32n2M8ZpLpcTnqWHsFcQgTfJU7O7f/aS0ZzQGPSSbtqDT6Zj
mUyl+17vIWR6IF9sZIUVyzfpYgwLKhbcAS4y2j5L9Z469hdAlO+ekQiG+r5jqFoz
7Mt0Q5X5bGlSNscpb/xVA1wf+5+9R+vnSUeVC06JIglJ4PVhHvG/LopyboBZ/1c6
+XUyo05f7O0oYtlNc/LMgRdg7c3r3NunysV+Ar3yVAhU/bQtCSwXVEqY0VThUWcI
0u1ufm8/0i2BWSlmy5A5lREedCf+3euvAgMBAAGjQjBAMA8GA1UdEwEB/wQFMAMB
Af8wDgYDVR0PAQH/BAQDAgGGMB0GA1UdDgQWBBSwDPBMMPQFWAJI/TPlUq9LhONm
UjANBgkqhkiG9w0BAQwFAAOCAgEAqqiAjw54o+Ci1M3m9Zh6O+oAA7CXDpO8Wqj2
LIxyh6mx/H9z/WNxeKWHWc8w4Q0QshNabYL1auaAn6AFC2jkR2vHat+2/XcycuUY
+gn0oJMsXdKMdYV2ZZAMA3m3MSNjrXiDCYZohMr/+c8mmpJ5581LxedhpxfL86kS
k5Nrp+gvU5LEYFiwzAJRGFuFjWJZY7attN6a+yb3ACfAXVU3dJnJUH/jWS5E4ywl
7uxMMne0nxrpS10gxdr9HIcWxkPo1LsmmkVwXqkLN1PiRnsn/eBG8om3zEK2yygm
btmlyTrIQRNg91CMFa6ybRoVGld45pIq2WWQgj9sAq+uEjonljYE1x2igGOpm/Hl
urR8FLBOybEfdF849lHqm/osohHUqS0nGkWxr7JOcQ3AWEbWaQbLU8uz/mtBzUF+
fUwPfHJ5elnNXkoOrJupmHN5fLT0zLm4BwyydFy4x2+IoZCn9Kr5v2c69BoVYh63
n749sSmvZ6ES8lgQGVMDMBu4Gon2nL2XA46jCfMdiyHxtN/kHNGfZQIG6lzWE7OE
76KlXIx3KadowGuuQNKotOrN8I1LOJwZmhsoVLiJkO/KdYE+HvJkJMcYr07/R54H
9jVlpNMKVv/1F2Rs76giJUmTtt8AF9pYfl3uxRuw0dFfIRDH+fO6AgonB8Xx1sfT
4PsJYGw=
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIBtjCCAVugAwIBAgITBmyf1XSXNmY/Owua2eiedgPySjAKBggqhkjOPQQDAjA5
MQswCQYDVQQGEwJVUzEPMA0GA1UEChMGQW1hem9uMRkwFwYDVQQDExBBbWF6b24g
Um9vdCBDQSAzMB4XDTE1MDUyNjAwMDAwMFoXDTQwMDUyNjAwMDAwMFowOTELMAkG
A1UEBhMCVVMxDzANBgNVBAoTBkFtYXpvbjEZMBcGA1UEAxMQQW1hem9uIFJvb3Qg
Q0EgMzBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABCmXp8ZBf8ANm+gBG1bG8lKl
ui2yEujSLtf6ycXYqm0fc4E7O5hrOXwzpcVOho6AF2hiRVd9RFgdszflZwjrZt6j
QjBAMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgGGMB0GA1UdDgQWBBSr
ttvXBp43rDCGB5Fwx5zEGbF4wDAKBggqhkjOPQQDAgNJADBGAiEA4IWSoxe3jfkr
BqWTrBqYaGFy+uGh0PsceGCmQ5nFuMQCIQCcAu/xlJyzlvnrxir4tiz+OpAUFteM
YyRIHN8wfdVoOw==
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIB8jCCAXigAwIBAgITBmyf18G7EEwpQ+Vxe3ssyBrBDjAKBggqhkjOPQQDAzA5
MQswCQYDVQQGEwJVUzEPMA0GA1UEChMGQW1hem9uMRkwFwYDVQQDExBBbWF6b24g
Um9vdCBDQSA0MB4XDTE1MDUyNjAwMDAwMFoXDTQwMDUyNjAwMDAwMFowOTELMAkG
A1UEBhMCVVMxDzANBgNVBAoTBkFtYXpvbjEZMBcGA1UEAxMQQW1hem9uIFJvb3Qg
Q0EgNDB2MBAGByqGSM49AgEGBSuBBAAiA2IABNKrijdPo1MN/sGKe0uoe0ZLY7Bi
9i0b2whxIdIA6GO9mif78DluXeo9pcmBqqNbIJhFXRbb/egQbeOc4OO9X4Ri83Bk
M6DLJC9wuoihKqB1+IGuYgbEgds5bimwHvouXKNCMEAwDwYDVR0TAQH/BAUwAwEB
/zAOBgNVHQ8BAf8EBAMCAYYwHQYDVR0OBBYEFNPsxzplbszh2naaVvuc84ZtV+WB
MAoGCCqGSM49BAMDA2gAMGUCMDqLIfG9fhGt0O9Yli/W651+kI0rz2ZVwyzjKKlw
CkcO8DdZEv8tmZQoTipPNU0zWgIxAOp1AE47xDqUEpHJWEadIRNyp4iciuRMStuW
1KyLa2tJElMzrdfkviT8tQp21KW8EA==
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIID7zCCAtegAwIBAgIBADANBgkqhkiG9w0BAQsFADCBmDELMAkGA1UEBhMCVVMx
EDAOBgNVBAgTB0FyaXpvbmExEzARBgNVBAcTClNjb3R0c2RhbGUxJTAjBgNVBAoT
HFN0YXJmaWVsZCBUZWNobm9sb2dpZXMsIEluYy4xOzA5BgNVBAMTMlN0YXJmaWVs
ZCBTZXJ2aWNlcyBSb290IENlcnRpZmljYXRlIEF1dGhvcml0eSAtIEcyMB4XDTA5
MDkwMTAwMDAwMFoXDTM3MTIzMTIzNTk1OVowgZgxCzAJBgNVBAYTAlVTMRAwDgYD
VQQIEwdBcml6b25hMRMwEQYDVQQHEwpTY290dHNkYWxlMSUwIwYDVQQKExxTdGFy
ZmllbGQgVGVjaG5vbG9naWVzLCBJbmMuMTswOQYDVQQDEzJTdGFyZmllbGQgU2Vy
dmljZXMgUm9vdCBDZXJ0aWZpY2F0ZSBBdXRob3JpdHkgLSBHMjCCASIwDQYJKoZI
hvcNAQEBBQADggEPADCCAQoCggEBANUMOsQq+U7i9b4Zl1+OiFOxHz/Lz58gE20p
OsgPfTz3a3Y4Y9k2YKibXlwAgLIvWX/2h/klQ4bnaRtSmpDhcePYLQ1Ob/bISdm2
8xpWriu2dBTrz/sm4xq6HZYuajtYlIlHVv8loJNwU4PahHQUw2eeBGg6345AWh1K
Ts9DkTvnVtYAcMtS7nt9rjrnvDH5RfbCYM8TWQIrgMw0R9+53pBlbQLPLJGmpufe
hRhJfGZOozptqbXuNC66DQO4M99H67FrjSXZm86B0UVGMpZwh94CDklDhbZsc7tk
6mFBrMnUVN+HL8cisibMn1lUaJ/8viovxFUcdUBgF4UCVTmLfwUCAwEAAaNCMEAw
DwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwHQYDVR0OBBYEFJxfAN+q
AdcwKziIorhtSpzyEZGDMA0GCSqGSIb3DQEBCwUAA4IBAQBLNqaEd2ndOxmfZyMI
bw5hyf2E3F/YNoHN2BtBLZ9g3ccaaNnRbobhiCPPE95Dz+I0swSdHynVv/heyNXB
ve6SbzJ08pGCL72CQnqtKrcgfU28elUSwhXqvfdqlS5sdJ/PHLTyxQGjhdByPq1z
qwubdQxtRbeOlKyWN7Wg0I8VRw7j6IPdj/3vQQF3zCepYoUz8jcI73HPdwbeyBkd
iEDPfUYd/x7H4c7/I9vG+o1VTqkC50cRRj70/b17KSa7qWFiNyi2LSr2EIZkyXCn
0q23KXB56jzaYyWf/Wi3MOxw+3WKt21gZ7IeyLnp2KhvAotnDU0mV3HaIPzBSlCN
sSi6
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIFazCCA1OgAwIBAgIRAIIQz7DSQONZRGPgu2OCiwAwDQYJKoZIhvcNAQELBQAw
TzELMAkGA1UEBhMCVVMxKTAnBgNVBAoTIEludGVybmV0IFNlY3VyaXR5IFJlc2Vh
cmNoIEdyb3VwMRUwEwYDVQQDEwxJU1JHIFJvb3QgWDEwHhcNMTUwNjA0MTEwNDM4
WhcNMzUwNjA0MTEwNDM4WjBPMQswCQYDVQQGEwJVUzEpMCcGA1UEChMgSW50ZXJu
ZXQgU2VjdXJpdHkgUmVzZWFyY2ggR3JvdXAxFTATBgNVBAMTDElTUkcgUm9vdCBY
MTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBAK3oJHP0FDfzm54rVygc
h77ct984kIxuPOZXoHj3dcKi/vVqbvYATyjb3miGbESTtrFj/RQSa78f0uoxmyF+
0TM8ukj13Xnfs7j/EvEhmkvBioZxaUpmZmyPfjxwv60pIgbz5MDmgK7iS4+3mX6U
A5/TR5d8mUgjU+g4rk8Kb4Mu0UlXjIB0ttov0DiNewNwIRt18jA8+o+u3dpjq+sW
T8KOEUt+zwvo/7V3LvSye0rgTBIlDHCNAymg4VMk7BPZ7hm/ELNKjD+Jo2FR3qyH
B5T0Y3HsLuJvW5iB4YlcNHlsdu87kGJ55tukmi8mxdAQ4Q7e2RCOFvu396j3x+UC
B5iPNgiV5+I3lg02dZ77DnKxHZu8A/lJBdiB3QW0KtZB6awBdpUKD9jf1b0SHzUv
KBds0pjBqAlkd25HN7rOrFleaJ1/ctaJxQZBKT5ZPt0m9STJEadao0xAH0ahmbWn
OlFuhjuefXKnEgV4We0+UXgVCwOPjdAvBbI+e0ocS3MFEvzG6uBQE3xDk3SzynTn
jh8BCNAw1FtxNrQHusEwMFxIt4I7mKZ9YIqioymCzLq9gwQbooMDQaHWBfEbwrbw
qHyGO0aoSCqI3Haadr8faqU9GY/rOPNk3sgrDQoo//fb4hVC1CLQJ13hef4Y53CI
rU7m2Ys6xt0nUW7/vGT1M0NPAgMBAAGjQjBAMA4GA1UdDwEB/wQEAwIBBjAPBgNV
HRMBAf8EBTADAQH/MB0GA1UdDgQWBBR5tFnme7bl5AFzgAiIyBpY9umbbjANBgkq
hkiG9w0BAQsFAAOCAgEAVR9YqbyyqFDQDLHYGmkgJykIrGF1XIpu+ILlaS/V9lZL
ubhzEFnTIZd+50xx+7LSYK05qAvqFyFWhfFQDlnrzuBZ6brJFe+GnY+EgPbk6ZGQ
3BebYhtF8GaV0nxvwuo77x/Py9auJ/GpsMiu/X1+mvoiBOv/2X/qkSsisRcOj/KK
NFtY2PwByVS5uCbMiogziUwthDyC3+6WVwW6LLv3xLfHTjuCvjHIInNzktHCgKQ5
ORAzI4JMPJ+GslWYHb4phowim57iaztXOoJwTdwJx4nLCgdNbOhdjsnvzqvHu7Ur
TkXWStAmzOVyyghqpZXjFaH3pO3JLF+l+/+sKAIuvtd7u+Nxe5AW0wdeRlN8NwdC
jNPElpzVmbUq4JUagEiuTDkHzsxHpFKVK7q4+63SM1N95R1NbdWhscdCb+ZAJzVc
oyi3B43njTOQ5yOf+1CceWxG1bQVs5ZufpsMljq4Ui0/1lvh+wjChP4kqKOJ2qxq
4RgqsahDYVvTH9w7jXbyLeiNdd8XM2w9U/t7y0Ff/9yi0GE44Za4rF2LN9d11TPA
mRGunUHBcnWEvgJBQl9nJEiU0Zsnvgc/ubhPgXRR4Xq37Z0j4r7g1SgEEzwxA57d
emyPxgcYxn/eR44/KJ4EBs+lVDR3veyJm+kXQ99b21/+jh5Xos1AnX5iItreGCc=
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIICGzCCAaGgAwIBAgIQQdKd0XLq7qeAwSxs6S+HUjAKBggqhkjOPQQDAzBPMQsw
CQYDVQQGEwJVUzEpMCcGA1UEChMgSW50ZXJuZXQgU2VjdXJpdHkgUmVzZWFyY2gg
R3JvdXAxFTATBgNVBAMTDElTUkcgUm9vdCBYMjAeFw0yMDA5MDQwMDAwMDBaFw00
MDA5MTcxNjAwMDBaME8xCzAJBgNVBAYTAlVTMSkwJwYDVQQKEyBJbnRlcm5ldCBT
ZWN1cml0eSBSZXNlYXJjaCBHcm91cDEVMBMGA1UEAxMMSVNSRyBSb290IFgyMHYw
EAYHKoZIzj0CAQYFK4EEACIDYgAEzZvVn4CDCuwJSvMWSj5cz3es3mcFDR0HttwW
+1qLFNvicWDEukWVEYmO6gbf9yoWHKS5xcUy4APgHoIYOIvXRdgKam7mAHf7AlF9
ItgKbppbd9/w+kHsOdx1ymgHDB/qo0IwQDAOBgNVHQ8BAf8EBAMCAQYwDwYDVR0T
AQH/BAUwAwEB/zAdBgNVHQ4EFgQUfEKWrt5LSDv6kviejM9ti6lyN5UwCgYIKoZI
zj0EAwMDaAAwZQIwe3lORlCEwkSHRhtFcP9Ymd70/aTSVaYgLXTWNLxBo1BfASdW
tL4ndQavEi51mI38AjEAi/V3bNTIZargCyzuFJ0nN6T5U6VR5CmD1/iQMVtCnwr1
/q4AaOeMSQ+2b1tbFfLn
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIIFVzCCAz+gAwIBAgINAgPlk28xsBNJiGuiFzANBgkqhkiG9w0BAQwFADBHMQsw
CQYDVQQGEwJVUzEiMCAGA1UEChMZR29vZ2xlIFRydXN0IFNlcnZpY2VzIExMQzEU
MBIGA1UEAxMLR1RTIFJvb3QgUjEwHhcNMTYwNjIyMDAwMDAwWhcNMzYwNjIyMDAw
MDAwWjBHMQswCQYDVQQGEwJVUzEiMCAGA1UEChMZR29vZ2xlIFRydXN0IFNlcnZp
Y2VzIExMQzEUMBIGA1UEAxMLR1RTIFJvb3QgUjEwggIiMA0GCSqGSIb3DQEBAQUA
A4ICDwAwggIKAoICAQC2EQKLHuOhd5s73L+UPreVp0A8of2C+X0yBoJx9vaMf/vo
27xqLpeXo4xL+Sv2sfnOhB2x+cWX3u+58qPpvBKJXqeqUqv4IyfLpLGcY9vXmX7w
Cl7raKb0xlpHDU0QM+NOsROjyBhsS+z8CZDfnWQpJSMHobTSPS5g4M/SCYe7zUjw
TcLCeoiKu7rPWRnWr4+wB7CeMfGCwcDfLqZtbBkOtdh+JhpFAz2weaSUKK0Pfybl
qAj+lug8aJRT7oM6iCsVlgmy4HqMLnXWnOunVmSPlk9orj2XwoSPwLxAwAtcvfaH
szVsrBhQf4TgTM2S0yDpM7xSma8ytSmzJSq0SPly4cpk9+aCEI3oncKKiPo4Zor8
Y/kB+Xj9e1x3+naH+uzfsQ55lVe0vSbv1gHR6xYKu44LtcXFilWr06zqkUspzBmk
MiVOKvFlRNACzqrOSbTqn3yDsEB750Orp2yjj32JgfpMpf/VjsPOS+C12LOORc92
wO1AK/1TD7Cn1TsNsYqiA94xrcx36m97PtbfkSIS5r762DL8EGMUUXLeXdYWk70p
aDPvOmbsB4om3xPXV2V4J95eSRQAogB/mqghtqmxlbCluQ0WEdrHbEg8QOB+DVrN
VjzRlwW5y0vtOUucxD/SVRNuJLDWcfr0wbrM7Rv1/oFB2ACYPTrIrnqYNxgFlQID
AQABo0IwQDAOBgNVHQ8BAf8EBAMCAYYwDwYDVR0TAQH/BAUwAwEB/zAdBgNVHQ4E
FgQU5K8rJnEaK0gnhS9SZizv8IkTcT4wDQYJKoZIhvcNAQEMBQADggIBAJ+qQibb
C5u+/x6Wki4+omVKapi6Ist9wTrYggoGxval3sBOh2Z5ofmmWJyq+bXmYOfg6LEe
QkEzCzc9zolwFcq1JKjPa7XSQCGYzyI0zzvFIoTgxQ6KfF2I5DUkzps+GlQebtuy
h6f88/qBVRRiClmpIgUxPoLW7ttXNLwzldMXG+gnoot7TiYaelpkttGsN/H9oPM4
7HLwEXWdyzRSjeZ2axfG34arJ45JK3VmgRAhpuo+9K4l/3wV3s6MJT/KYnAK9y8J
ZgfIPxz88NtFMN9iiMG1D53Dn0reWVlHxYciNuaCp+0KueIHoI17eko8cdLiA6Ef
MgfdG+RCzgwARWGAtQsgWSl4vflVy2PFPEz0tv/bal8xa5meLMFrUKTX5hgUvYU/
Z6tGn6D/Qqc6f1zLXbBwHSs09dR2CQzreExZBfMzQsNhFRAbd03OIozUhfJFfbdT
6u9AWpQKXCBfTkBdYiJ23//OYb2MI3jSNwLgjt7RETeJ9r/tSQdirpLsQBqvFAnZ
0E6yove+7u7Y/9waLd64NnHi/Hm3lCXRSHNboTXns5lndcEZOitHTtNCjv0xyBZm
2tIMPNuzjsmhDYAPexZ3FL//2wmUspO8IFgV6dtxQ/PeEMMA3KgqlbbC1j+Qa3bb
bP6MvPJwNQzcmRk13NfIRmPVNnGuV/u3gm3c
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIICCTCCAY6gAwIBAgINAgPluILrIPglJ209ZjAKBggqhkjOPQQDAzBHMQswCQYD
VQQGEwJVUzEiMCAGA1UEChMZR29vZ2xlIFRydXN0IFNlcnZpY2VzIExMQzEUMBIG
A1UEAxMLR1RTIFJvb3QgUjMwHhcNMTYwNjIyMDAwMDAwWhcNMzYwNjIyMDAwMDAw
WjBHMQswCQYDVQQGEwJVUzEiMCAGA1UEChMZR29vZ2xlIFRydXN0IFNlcnZpY2Vz
IExMQzEUMBIGA1UEAxMLR1RTIFJvb3QgUjMwdjAQBgcqhkjOPQIBBgUrgQQAIgNi
AAQfTzOHMymKoYTey8chWEGJ6ladK0uFxh1MJ7x/JlFyb+Kf1qPKzEUURout736G
jOyxfi//qXGdGIRFBEFVbivqJn+7kAHjSxm65FSWRQmx1WyRRK2EE46ajA2ADDL2
4CejQjBAMA4GA1UdDwEB/wQEAwIBhjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQW
BBTB8Sa6oC2uhYHP0/EqEr24Cmf9vDAKBggqhkjOPQQDAwNpADBmAjEA9uEglRR7
VKOQFhG/hMjqb2sXnh5GmCCbn9MN2azTL818+FsuVbu/3ZL3pAzcMeGiAjEA/Jdm
ZuVDFhOD3cffL74UOO0BzrEXGhF16b0DjyZ+hOXJYKaV11RZt+cRLInUue4X
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIICCTCCAY6gAwIBAgINAgPlwGjvYxqccpBQUjAKBggqhkjOPQQDAzBHMQswCQYD
VQQGEwJVUzEiMCAGA1UEChMZR29vZ2xlIFRydXN0IFNlcnZpY2VzIExMQzEUMBIG
A1UEAxMLR1RTIFJvb3QgUjQwHhcNMTYwNjIyMDAwMDAwWhcNMzYwNjIyMDAwMDAw
WjBHMQswCQYDVQQGEwJVUzEiMCAGA1UEChMZR29vZ2xlIFRydXN0IFNlcnZpY2Vz
IExMQzEUMBIGA1UEAxMLR1RTIFJvb3QgUjQwdjAQBgcqhkjOPQIBBgUrgQQAIgNi
AATzdHOnaItgrkO4NcWBMHtLSZ37wWHO5t5GvWvVYRg1rkDdc/eJkTBa6zzuhXyi
QHY7qca4R9gq55KRanPpsXI5nymfopjTX15YhmUPoYRlBtHci8nHc8iMai/lxKvR
HYqjQjBAMA4GA1UdDwEB/wQEAwIBhjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQW
BBSATNbrdP9JNqPV2Py1PsVq8JQdjDAKBggqhkjOPQQDAwNpADBmAjEA6ED/g94D
9J+uHXqnLrmvT/aDHQ4thQEd0dlq7A/Cr8deVl5c1RxYIigL9zC2L7F8AjEA8GE8
p/SgguMh1YQdc4acLa/KNJvxn7kjNuK8YAOdgLOaVsjh4rsUecrNIdSUtUlD
-----END CERTIFICATE-----

-----BEGIN CERTIFICATE-----
MIIDjjCCAnagAwIBAgIQAzrx5qcRqaC7KGSxHQn65TANBgkqhkiG9w0BAQsFADBh
MQswCQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3
d3cuZGlnaWNlcnQuY29tMSAwHgYDVQQDExdEaWdpQ2VydCBHbG9iYWwgUm9vdCBH
MjAeFw0xMzA4MDExMjAwMDBaFw0zODAxMTUxMjAwMDBaMGExCzAJBgNVBAYTAlVT
MRUwEwYDVQQKEwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5j
b20xIDAeBgNVBAMTF0RpZ2lDZXJ0IEdsb2JhbCBSb290IEcyMIIBIjANBgkqhkiG
9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuzfNNNx7a8myaJCtSnX/RrohCgiN9RlUyfuI
2/Ou8jqJkTx65qsGGmvPrC3oXgkkRLpimn7Wo6h+4FR1IAWsULecYxpsMNzaHxmx
1x7e/dfgy5SDN67sH0NO3Xss0r0upS/kqbitOtSZpLYl6ZtrAGCSYP9PIUkY92eQ
q2EGnI/yuum06ZIya7XzV+hdG82MHauVBJVJ8zUtluNJbd134/tJS7SsVQepj5Wz
tCO7TG1F8PapspUwtP1MVYwnSlcUfIKdzXOS0xZKBgyMUNGPHgm+F6HmIcr9g+UQ
vIOlCsRnKPZzFBQ9RnbDhxSJITRNrw9FDKZJobq7nMWxM4MphQIDAQABo0IwQDAP
BgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBhjAdBgNVHQ4EFgQUTiJUIBiV
5uNu5g/6+rkS7QYXjzkwDQYJKoZIhvcNAQELBQADggEBAGBnKJRvDkhj6zHd6mcY
1Yl9PMWLSn/pvtsrF9+wX3N3KjITOYFnQoQj8kVnNeyIv/iPsGEMNKSuIEyExtv4
NeF22d+mQrvHRAiGfzZ0JFrabA0UWTW98kndth/Jsw1HKj2ZL7tcu7XUIOGZX1NG
Fdtom/DzMNU+MeKNhJ7jitralj41E6Vf8PlwUHBHQRFXGU7Aj64GxJUTFy8bJZ91
8rGOmaFvE7FBcf6IKshPECBV1/MUReXgRPTqh5Uykw7+U0b6LJ3/iyK5S9kJRaTe
pLiaWN0bfVKfjllDiIGknibVb63dDcY3fe0Dkhvld1927jyNxF1WW6LZZm6zNTfl
MrY=
-----END CERTIFICATE-----
-----BEGIN CERTIFICATE-----
MIICPzCCAcWgAwIBAgIQBVVWvPJepDU1w6QP1atFcjAKBggqhkjOPQQDAzBhMQsw
CQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3d3cu
ZGlnaWNlcnQuY29tMSAwHgYDVQQDExdEaWdpQ2VydCBHbG9iYWwgUm9vdCBHMzAe
Fw0xMzA4MDExMjAwMDBaFw0zODAxMTUxMjAwMDBaMGExCzAJBgNVBAYTAlVTMRUw
EwYDVQQKEwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20x
IDAeBgNVBAMTF0RpZ2lDZXJ0IEdsb2JhbCBSb290IEczMHYwEAYHKoZIzj0CAQYF
K4EEACIDYgAE3afZu4q4C/sLfyHS8L6+c/MzXRq8NOrexpu80JX28MzQC7phW1FG
fp4tn+6OYwwX7Adw9c+ELkCDnOg/QW07rdOkFFk2eJ0DQ+4QE2xy3q6Ip6FrtUPO
Z9wj/wMco+I+o0IwQDAPBgNVHRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBhjAd
BgNVHQ4EFgQUs9tIpPmhxdiuNkHMEWNpYim8S8YwCgYIKoZIzj0EAwMDaAAwZQIx
AK288mw/EkrRLTnDCgmXc/SINoyIJ7vmiI1Qhadj+Z4y3maTD/HMsQmP3Wyr+mt/
oAIwOWZbwmSNuJ5Q3KjVSaLtx9zRSX8XAbjIho9OjIgrqJqpisXRAL34VOKa5Vt8
sycX
-----END CERTIFICATE-----

"""
        private val BLOCKED_HOST_EXACT = "home.arpa fritz.box router.asus.com tplinkwifi.net speedport.ip 42foo.com smackaho.st ratchetlocal.com gateway.2wire.net fritz.repeater easy.box kabel.box fritz.nas o2.box extender.linksys.com setup.ampedwireless.com my.keenetic.net mabbox.bytel.fr vodafone.station hi.link connect.box alice.box repeater.asus.com ntt.setup belkin.range mijnmodem.kpn luyou.360.cn router.synology.com pocket.wifi vodafone.connect zyxel.box dishy.starlink.com my.meraki.com unleashed.ruckuswireless.com instant.arubanetworks.com pi.hole jiofiber.local.html jiofi.local.html homerouter.cpe".split(" ")
        private val BLOCKED_HOST_SUFFIX = "fritz.box router.asus.com tplinkwifi.net routerlogin.net routerlogin.com freebox.fr asusrouter.com miwifi.com tplinkmodem.net localtest.me lvh.me vcap.me traefik.me local.gd fuf.me localhost.direct localho.st point2this.com attlocal.net tplinkrepeater.net localtls.dev mwlogin.net tendawifi.com linksyssmartwifi.com melogin.cn myfiosgateway.com tplinklogin.net tplinkextender.net tplinkplc.net mynetworksettings.com orbilogin.com mywifiext.net mywifiext.com tplogin.cn falogin.cn hiwifi.com tplinkdeco.net orbilogin.net netgearlogin.com netgearlogin.net dlinkrouter.com itotolink.net netis.cc aterm.me cudy.net cudyre.net zyxelwifi.com att.local.net myfritz.net asuscomm.com quickconnect.to tplinkdns.com mynetgear.com dlinkddns.com duckdns.org no-ip.com no-ip.org ddns.net dyndns.org dynu.com dynv6.net hopto.org zapto.org sytes.net dynalias.com freemyip.com changeip.com afraid.org ngrok.io ngrok.app ngrok-free.app trycloudflare.com loca.lt serveo.net localhost.run myqnapcloud.com myasustor.com buffalonas.com .ts.net pagekite.me localtunnel.me synology.me ui.nabu.casa glddns.com cfargotunnel.com plex.direct sn.mynetname.net myds.me diskstation.me keenetic.link keenetic.pro drayddns.com noip.com myftp.org servehttp.com myvnc.com webhop.me serveminecraft.net bounceme.net redirectme.net viewdns.net pinggy.link localxpose.io lhr.life devtunnels.ms serveousercontent.com bore.pub tunnelto.dev sharedwithexpose.com loclx.io zrok.io tunnelmole.net portmap.io portmap.host localcan.dev trylocalcan.com loophole.site tnas.link tnas2.link netbird.cloud ddnsfree.com ddnsgeek.com freeddns.org kozow.com mywire.org webredirect.org no-ip.biz no-ip.info no-ip.net dyndns-home.com dyndns-at-home.com dyndns-office.com dyndns-remote.com dyndns-server.com wdmycloud.com mycloud.com nabu.casa servegame.com serveftp.com gotdns.com homeip.net homelinux.com homelinux.net homelinux.org dnsalias.com dnsalias.net dnsalias.org dyndns.biz dyndns.info dyndns.tv dyndns.ws mooo.com chickenkiller.com crabdance.com ignorelist.com twilightparadox.com homeftp.net homeftp.org homedns.org ath.cx mine.nu podzone.net podzone.org selfip.com selfip.net selfip.org servebbs.com servebbs.net servebbs.org servegame.org serveftp.org no-ip.ca myftp.biz dscloud.me dscloud.biz dscloud.mobi familyds.com familyds.net familyds.org dsmycloud.com dtdns.net dnsdynamic.org changeip.net changeip.org ipv64.net ddnss.de servebeer.com serveblog.net servemp3.com dyn-o-saur.com kicks-ass.net is-a-geek.com webhop.biz 3322.org oicp.net vicp.cc cpolar.io ezconnect.to spdns.de dynaccess.com dnsdojo.com strangled.net .us.to i234.me mycloudnas.com noip.me gotdns.org webhop.net readycloud.netgear.com homeunix.com homeunix.net homeunix.org hobby-site.com hobby-site.org is-a-chef.com is-a-geek.net is-a-geek.org is-a-guru.com is-a-knight.org is-a-linux-user.org is-a-musician.com is-a-nurse.com is-a-painter.com is-a-player.com is-a-rockstar.com is-a-student.com is-a-teacher.com is-a-techie.com natappfree.cc natapp.cc cpolar.cn cpolar.top telebit.io inlets.dev dyndns-at-work.com dyndns-blog.com dyndns-free.com dyndns-mail.com dyndns-pics.com dyndns-web.com dyndns-wiki.com endofinternet.com endofinternet.net endofinternet.org game-host.org getmyip.com cable-modem.org dynalias.net dynalias.org ngrok.dev socketxp.com publicvm.com rbndr.us rebind.network forwardhq.com ddnss.eu ddnss.org ddnss.at ddnss.nl ddnss.be ddnss.fr ddnss.pl ddnss.dk ddnss.lu ddnss.li myddnss.de ddnss24.de dyndns1.de home-webserver.de myhome-server.de dyn-ip24.de dynip24.eu dyn-ip24.eu dynu.net playit.gg playit.plus joinmc.link tunnl.gg pyjam.as xip.io dyndns.com dyndns.net jumpingcrab.com giize.com gleeze.com srv.us dsmynas.com dsmynas.net dsmynas.org dsweb.me dshost.me keenetic.name rt3.io yoics.net at-band-camp.net barrel-of-knowledge.info better-than.tv blogdns.com blogdns.net blogdns.org blogsite.org boldlygoingnowhere.org broke-it.net buyshouses.net does-it.net doesntexist.com doesntexist.org dontexist.com dontexist.net dontexist.org doomdns.org dvrdns.org dyndns-ip.com dyndns-work.com endoftheinternet.org est-a-la-maison.com est-le-patron.com est-mon-blogueur.com for-better.biz for-more.biz for-our.info for-some.biz ftpaccess.cc game-server.cc gets-it.net groks-the.info groks-this.info ham-radio-op.net here-for-more.info iamallama.com accesscam.org camdvr.org casacam.net linkpc.net myddns.me gotdns.ch packetriot.net is-a-bruinsfan.org is-a-bulls-fan.com is-a-caterer.com is-a-celticsfan.org is-a-designer.com is-a-doctor.com is-a-financialadvisor.com is-a-hunter.com is-a-landscaper.com is-a-lawyer.com is-a-nascarfan.com is-a-patsfan.org is-a-personaltrainer.com is-a-photographer.com is-a-republican.com is-a-socialist.com is-a-soxfan.org is-a-therapist.com merseine.nu shacknet.nu thruhere.net worse-than.tv app.github.dev gitpod.io replit.dev dns.army dns.navy v6.army v6.navy v6.rocks barrell-of-knowledge.info cechire.com dnsdojo.net dnsdojo.org for-the.biz forgot.her.name forgot.his.name from-me.org fuettertdasnetz.de in-the-band.net is-a-anarchist.com is-a-blogger.com is-a-bookkeeper.com is-a-candidate.org is-a-chef.net is-a-chef.org is-a-conservative.com is-a-cpa.com is-a-cubicle-slave.com is-a-democrat.com is-a-green.com is-a-hard-worker.com is-a-liberal.com is-a-libertarian.com is-a-llama.com is-an-accountant.com is-an-actor.com is-an-actress.com is-an-anarchist.com is-an-artist.com is-an-engineer.com is-an-entertainer.com is-by.us is-certified.com is-found.org is-gone.com is-into-anime.com is-into-cars.com is-into-cartoons.com is-into-games.com is-leet.com is-lost.org is-not-certified.com is-saved.org is-slick.com is-uberleet.com is-very-bad.org is-very-evil.org is-very-good.org is-very-nice.org is-very-sweet.org is-with-theband.com isa-geek.com isa-geek.net isa-geek.org isa-hockeynut.com issmarterthanyou.com isteingeek.de istmein.de kicks-ass.org knowsitall.info land-4-sale.us lebtimnetz.de leitungsen.de likes-pie.com likescandy.com merseine.com merseine.org misconfused.org mypets.ws myphotos.cc neat-url.com office-on-the.net on-the-web.tv readmyblog.org remotecam.nu saves-the-whales.com scrapper-site.net scrapping.cc selfip.biz selfip.info sells-for-less.com sells-for-u.com sells-it.net sellsyourhome.org serveftp.net shacknet.biz shacknet.us shaqnet.nu simple-url.com space-to-rent.com stuff-4-sale.org stuff-4-sale.us teaches-yoga.com traeumtgerade.de webhop.info webhop.org writesthisblog.com from-ak.com from-al.com from-ar.com from-ca.com from-ct.com from-dc.com from-de.com from-fl.com from-ga.com from-hi.com from-ia.com from-id.com from-il.com from-in.com from-ks.com from-ky.com from-ma.com from-md.com from-mi.com from-mn.com from-mo.com from-ms.com from-mt.com from-nc.com from-nd.com from-ne.com from-nh.com from-nj.com from-nm.com from-nv.com from-oh.com from-ok.com from-on.com from-pa.com from-pr.com from-ri.com from-sc.com from-sd.com from-tn.com from-tx.com from-ut.com from-va.com from-vt.com from-wa.com from-wi.com from-wv.com from-wy.com from-az.net from-co.net from-la.net from-ny.net dedyn.io spdyn.de gnway.cc vicp.net oicp.vip f3322.net natfrp.cloud localto.net ngrok-free.dev ui.direct ddns.me ddns.info ddns.name ddns.us ddnslive.com ddnsking.com ddnsguru.com ddns-dvr.com angelcamddns.com now-dns.com ydns.io nsupdate.info duiadns.net gl-inet.com diskstation.eu diskstation.org dnshome.de dnsdynamic.net dynamicdns.co.uk dynamicdns.biz dhs.org dhis.org tzo.com dyns.net dipdns.net amcrestddns.com myfoscam.org foscam.org dyn.ee dynserv.com dynserv.net dynserv.org dyndns.dk kyed.com lir.dk yaboo.dk dns2go.com idleplay.net darktech.org etowns.com user32.com tftpd.net ddns.nu goip.de dy.fi dynvpn.de selfhost.eu fixip.org ipfix.it able.or.kr ddo.jp dnsever.com dyndns.it dyndnss.net dynsip.org 3322.net 8866.net xicp.net oray.com 123nat.com all123.net iok.la cjb.net cable.nu optus.nu evangelion.nu dynamic-site.net dnsd.be dnsexit.com desec.io ddns.me.uk ddns.mobi ddns.ms ddnssec.de dhcp.biz dns-dynamic.net dnsdyn.net dnset.com dnsfor.me dnshome.icu dnsname.org dnsomatic.com dnsup.net doomdns.com dynip.dev phone-home.org tuns.sh repl.co replit.app 001www.com 0rg.us 0x.no 100mountain.com 10dv.com 10x.es 120v.ac 1337.cx 16-b.it 1cooldns.com 1dumb.com 24-7.ro 25u.com 2fine.de 2mydns.net 2p.fm 2waky.com 32-b.it 360digit.com 3-a.net 3dxtras.com 3n.cc 3trust.com 3utilities.com 404.mn 4dq.com 4khdcamera.com 4mydomain.com 4pu.com 4twenty.us 64-b.it 688.org 69.mu ddnsapp.com ddns.com.br ddns.com.co ddns.winco.com.br de-a.org dearabba.org death-by-monkeys.com demosoftonline.com demoteam.ch dh3.com digikabel.hu digitalgroupe.com dip.jp ditchyourip.com divx.se diyplans.org dmtr.ru dnet.hu dnmcoffman.com dns04.com dns05.com dns1.us dns2.us dnsabr.com dns-auth.com dns-auth.net dns-cloud.net dns-dns.com dnsfailover.net dnsiskinky.com d-n-s.name dnsnet.info dnsnew.org d-n-s.org.uk dnspod.cn dnsrd.com dns-report.com dns-stuff.com dyn-access.biz dynamai.com dynamicdns.co dynamicdns.com zonomi.com darsite.com dns4biz.de dnsmadeeasy.com dnspark.com dtdns.com dynaccess.de dynamip.com dyn.ro dyndsl.com dynip.com dyns.cx dynup.net homepc.org hldns.com minidns.net myserver.org nettica.com ods.org planetdns.net prout.be sitelutions.com staticcling.org whyi.org xname.org widge.net worldwidedns.net activedns.co.za dyndnsservices.com zerigo.com yi.org thatip.com system-ns.com nubem.com nicolas.cx dynfree.com dyndns.berlin dynamicdomain.net hn.org dumb1.com wikababa.com dynamic-dns.net servequake.com tzo.net tzo.org tzo.cc freelancedeveloper.com ohflip.com microtech.co.gg easydns4u.com weedns.com b0b.org zoneedit.com easydns.com .uk.to anondns.net authorizeddns.net authorizeddns.org authorizeddns.us avandns.com boxathome.net changeip.biz changeip.co.uk changeip.me changeip.name changeip.us cleansite.biz cleansite.info cleansite.us clienturl.net cloudns.asia cloudns.be cloudns.cc cloudns.ch cloudns.cl cloudns.in cloudns.info cloudns.net cloudns.org codns.com con-ip.com dnyp.com dropfiles.net duia.eu duia.ro duia.us dvrcam.info dvr-ddns.com dyn-access.info dyn-access.net dyn-access.org dynamicdns.me.uk dynamicdns.org.uk dynamic-dns.us dynamic.domains dynamic-m.com dynamisches-dns.de dynathome.net dyn.ch dyndns.icu dyndns.ip.org dyndns.pro dyndns.za.org dynect.net dynet.com dynip.org dyn.mk dynns.com dyns.be dynssl.com dynuddns.com dynuddns.net dynu.systems dynv4.net dynv6.com dyn-vpn.de dyyndns.net easydns.info easydns.net easydns.org entrydns.net entrydns.org expired-dns.com ez-ip.net fagdns.com feste-ip.net freeddns.com freeddns.uk freeddns.us freedynamicdns.net freedynamicdns.org freetcp.com freshdns.com gslb.me h0stname.net hldns.ru home.kg homelinuxserver.org homenode.ca homepc.it homesecuritymac.com homesecuritypc.com hopto.me host2go.net https443.net https443.org ieserver.net ip-ddns.com ip-dynamic.com ipupdater.com isageek.net it.cx ivc.cc ix.tc iz.rs lflink.com lflinkup.com lflinkup.net lflinkup.org loginto.me loseyourip.com metadns.cx mooo.info myddns.com myddns.rocks mydns.bz mydns.jp myftp.info myftp.name myiphost.com myip.org mynetav.com mynetav.net mynetav.org myonlineportal.com myonlineportal.net mypcanywhere.org mysecuritycamera.com mysecuritycamera.net mysecuritycamera.org .my.to my-vigor.de my-wan.de mywww.biz nat-ddns.com netcraze.pro no-ip.co.uk noipdns.com noipdns.net no-ip.fr noipfreedns.com noip.net noip.pl noiptos.com noip.us nowddns.com now-dns.net now-dns.org now-dns.top now.im ns01.biz ns01.info ns01.us ns02.biz ns02.info ns02.us ns1.name ns2.name ns3.name nufszone.com nx.tc ocry.com oemdns.com onedumb.com onmypc.biz onmypc.info onmypc.net onmypc.org onmypc.us onthewifi.com ooguy.com opior.com otzo.com ownip.net packeting.eu php-dev.net planetdns.ca pointto.us port0.org port25.biz portfwd.com portrelay.com privatedns.com privatedns.org proxydns.com punked.us .qc.to quicksytes.com raspberryip.com resolve.bar .ro.lt .ron.si .root.sx routemehome.com .rr.nu .rum.si scay.net seahorsenet.com securityexploits.com securitytactics.com semelcgmf.com sendsmtp.com sequoiapartners.com serendipityshores.com servecounterstrike.com serveexchange.com servehalflife.com serveirc.com servep2p.com servepics.com servernux.com serverpit.com serverthuis.com servesarcasm.com serveuser.com serveusers.com servehumour.com sexidude.com sexmistrz.pl sexxxy.biz shadir.com sharkltd.com sheepindonesia.org shekinahphotography.com shitcunt.info shogun.ca showmyhomes.com silksky.com simplecharity.com sixth.biz slasdot.com sline.net slyip.net smelly.cc socialadhesion.com softether.net solfa.org solidmation.com sonnish.com spacetechnology.net spectrumnet.bg spelar.se spottt.com spr.io sqlconcepts.com squirly.info srvdns.de ssitech.bg ssl443.org ssmailer.com star.is stemmetje.com stes.fi stfu-kthx.net stocktester.ru stoupin.ru strato.com stroyexpert.org stufftoread.com stughead.com stuns.org sumibi.org sundby.com surak.kz surfnet.ca syno-ds.de synology-diskstation.de synology-ds.de synoserver.com syntereo.com sysadminetworks.com tallison.com tamaragibson.com tantrum.org tcp4.me tdkare.ru techproddns.com tedfullwood.com tekkennetwork.com teleconomiser.com texasdollies.com thaieasydns.com thddns.net theblacklist.org the-button.com thehomeserver.net themcmillans.org thenest.org thenme.net thesemmels.com theworkpc.com thingsnewandused.com tinyrealm.com tobuy.us toh.info t-online.hu topdns.com toshibanetcam.com toythieves.com trickip.net trickip.org trieditmyself.com tru.io truthvid.com tscng.org tth.cl tunnelbroker.net tvlinux.com twodns.de twsuser.com".split(" ")
        private val BLOCKED_HOST_PREFIX = "192.168. 10. 127.".split(" ")
        private val BLOCKED_HOST_EXACT_SET = BLOCKED_HOST_EXACT.toHashSet()
        private val BLOCKED_HOST_SUFFIX_SET = BLOCKED_HOST_SUFFIX.filter { !it.startsWith(".") }.toHashSet()
        private val BLOCKED_HOST_DOTTED = BLOCKED_HOST_SUFFIX.filter { it.startsWith(".") }
        private val BLOCKED_TLD_SUFFIX = listOf(".local", ".localdomain", ".private", ".router", ".home.arpa", ".internal", ".onion", ".invalid", ".test", ".example", ".lan", ".home", ".corp", ".intranet", ".alt")
        private val westernCountries = setOf(
            "united states", "usa", "united kingdom", "uk", "canada", "australia", "new zealand",
            "france", "germany", "spain", "italy", "ireland", "sweden", "norway", "denmark", "netherlands", "belgium", "austria", "switzerland", "poland", "portugal", "finland", "greece", "czech", "romania", "hungary", "iceland", "russia", "ukraine",
            "england", "scotland", "wales", "great britain", "britain", "america", "us", "czechia", "holland", "luxembourg", "croatia", "bulgaria", "slovakia", "slovenia", "estonia", "latvia", "lithuania", "malta", "cyprus"
        )

        private val westernRegexes = westernCountries.map { Regex("\\b" + Regex.escape(it) + "\\b") }
        private val yearRegex = Regex("(?<!\\d)(18|19|20)\\d{2}(?!\\d)")
        private val indiaRegex = Regex(
            "(?<![a-z0-9])(india|indian|pakistan|pakistani|bangladesh|bangladeshi|nepal|nepali|nepalese|sri[ _-]?lanka|sri[ _-]?lankan|bollywood|hindi|tamil|telugu|malayalam|kannada|punjabi|bhojpuri|marathi|gujarati|bengali|urdu|sinhala)(?![a-z0-9])"
        )
        @Volatile private var lastGoodHost = 0
        private val QUALITY_DIM = Regex("\\s*[xX×*]\\s*")
        private val QUALITY_UHD = Regex("^(?:uhd|4k)([2-9]\\d{2}|\\d{4})")
        private val QUALITY_8K = Regex("^8k([2-9]\\d{2}|\\d{4})")
        private val QUALITY_QHD = Regex("^(?:2k|qhd|wqhd)([2-9]\\d{2}|\\d{4})")
        private val QUALITY_FHD = Regex("^(?:fhd|fullhd)([2-9]\\d{2}|\\d{4})")
        private val QUALITY_HDSD = Regex("^(?:hd|sd)([2-9]\\d{2}|\\d{4})")
        private val QUALITY_NUM = Regex("(\\d{2,4})(?:[pi]|hd|fhd|uhd|sd)")
        private val ID_DIGITS_RE = Regex("""\d{10,}""")
        private val DURATION_RE_1 = Regex("^(?:(\\d+(?:\\.\\d+)?)\\s*(?:h|hours?|hrs?))?\\s*(?:(\\d+(?:\\.\\d+)?)\\s*(?:m|minutes?|mins?))?\\s*(?:(\\d+(?:\\.\\d+)?)\\s*(s|seconds?|secs?)?)?$", RegexOption.IGNORE_CASE)
        private val DURATION_RE_2 = Regex("^(\\d+):(\\d{1,2})(?::(\\d{1,2}))?$")
        private val DURATION_RE_3 = Regex("(\\d+(?:\\.\\d+)?)\\s*h", RegexOption.IGNORE_CASE)
        private val DURATION_RE_4 = Regex("^\\s*(\\d+)\\s*s", RegexOption.IGNORE_CASE)
        private val DURATION_RE_5 = Regex("(\\d+)")
        private val DURATION_RE_6 = Regex("^(\\d+)\\s*s$", RegexOption.IGNORE_CASE)
        private val DURATION_RE_7 = Regex("(\\d+(?:\\.\\d+)?)")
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
        private val SIGNING_KEY: ByteArray by lazy {
            Base64.decode(String(Base64.decode(KEY_DEFAULT_B64, Base64.DEFAULT), Charsets.UTF_8), Base64.DEFAULT)
        }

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
        "ranking:8617025562613270856" to "Anime",
        "ranking:5307082080063488480" to "Western",
        "genre:Horror" to "Horror",
        "genre:Action" to "Action",
        "genre:Comedy" to "Comedy",
        "genre:Romance" to "Romance",
        "genre:Thriller" to "Thriller",
        "genre:Sci-Fi" to "Sci-Fi",
        "genre:Crime" to "Crime",
        "genre:Fantasy" to "Fantasy",
        "keyword:Marvel" to "Marvel",
        "keyword:DC" to "DC",
        "keyword:Disney" to "Disney",
        "keyword:Pixar" to "Pixar",
    )

    // ---------------------------------------------------------------- signing

    private fun md5Hex(input: ByteArray, length: Int = input.size): String {
        val digest = MessageDigest.getInstance("MD5").apply { update(input, 0, length) }.digest()
        val hex = "0123456789abcdef"
        val sb = StringBuilder(digest.size * 2)
        for (b in digest) { sb.append(hex[(b.toInt() shr 4) and 0xf]); sb.append(hex[b.toInt() and 0xf]) }
        return sb.toString()
    }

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
        val bodyHash = if (bytes != null) md5Hex(bytes, minOf(bytes.size, 102400)) else ""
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
        mac.init(SecretKeySpec(SIGNING_KEY, "HmacMD5"))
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
            for (hostIdx in HOSTS.indices.map { (lastGoodHost + it) % HOSTS.size }) {
                val host = HOSTS[hostIdx]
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
                        http.post(url, headers = headers, allowRedirects = false, requestBody = (body ?: "").toRequestBody(contentType.toMediaType()))
                    } else {
                        http.get(url, headers = headers, allowRedirects = false)
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    lastError = "$host: ${e.message}"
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
                    if (parsed != null) { lastGoodHost = hostIdx; return parsed }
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
        raw.trim().take(20000).replace("-", "").replace("_", "").trim('[', ']').replace(QUALITY_DIM, "x").split(',', ';', '|', ' ', '/').mapNotNull { tok ->
            val t = tok.trim().lowercase(Locale.ROOT)
            when {
                t.startsWith("4k") || t.startsWith("uhd") -> QUALITY_UHD.find(t)?.groupValues?.get(1)?.toIntOrNull() ?: 2160
                t.startsWith("8k") -> QUALITY_8K.find(t)?.groupValues?.get(1)?.toIntOrNull() ?: 4320
                t.startsWith("2k") || t.startsWith("qhd") || t.startsWith("wqhd") -> QUALITY_QHD.find(t)?.groupValues?.get(1)?.toIntOrNull() ?: 1440
                t.startsWith("fhd") || t.startsWith("fullhd") -> QUALITY_FHD.find(t)?.groupValues?.get(1)?.toIntOrNull() ?: 1080
                t.startsWith("hd") && !t.startsWith("hdr") -> QUALITY_HDSD.find(t)?.groupValues?.get(1)?.toIntOrNull() ?: 720
                t.startsWith("sd") && !t.startsWith("sdr") -> QUALITY_HDSD.find(t)?.groupValues?.get(1)?.toIntOrNull() ?: 480
                else -> QUALITY_NUM.find(t)?.groupValues?.get(1)?.toIntOrNull()
                    ?: t.split("x").mapNotNull { it.toIntOrNull() }.takeIf { it.size == 2 }?.minOrNull()
                    ?: t.toIntOrNull()
            }?.takeIf { it in 1..4320 }
        }.maxOrNull() ?: 0

    private fun isJunkValue(v: Any?): Boolean = when (v) {
        null, JSONObject.NULL -> true
        is JSONArray -> v.length() == 0 || (v.length() <= 8 && (0 until v.length()).all { isJunkValue(v.opt(it)) })
        is JSONObject -> v.length() == 0 || (v.length() == 1 && ((v.opt("url") == "" || v.opt("url") === JSONObject.NULL) || (v.opt("subjectId") == "" || v.opt("subjectId") === JSONObject.NULL)))
        else -> v.toString().let { it.isBlank() || (it.length <= 32 && it.trim().replace(" ", "") in listOf("", "{}", "[]", "0", "0000", "null", "undefined", "{\"url\":\"\"}", "[{}]", "[[{}]]", "[{\"subjectId\":\"\"}]")) }
    }

    private fun pickData(root: JSONObject): JSONObject? {
        val usableKeys = listOf("subjectList", "subjects", "items", "results", "title", "name", "streams", "resourceDetectors", "dubs", "detailUrl", "movieItems", "extCaptions", "data", "list", "pager", "seasons")
        val picked = root.optJSONObject("data")?.takeIf { d -> usableKeys.any { k ->
            when (val v = d.opt(k)) {
                is JSONArray -> v.length() > 0 && !(v.length() == 1 && (v.opt(0) == "" || (v.optJSONObject(0)?.length() == 0) || v.optJSONArray(0)?.length() == 0 || v.optJSONObject(0)?.optString("subjectId") == "" && v.optJSONObject(0)?.length() == 1))
                is JSONObject -> v.length() > 0
                null -> false
                else -> !isJunkValue(v)
            }
        } }
            ?: root.optJSONObject("subject") ?: root.optJSONObject("data")
        val sibling = if (picked === root.optJSONObject("subject")) root.optJSONObject("data") else root.optJSONObject("subject")
        sibling?.let { subj ->
            if (picked != null && subj !== picked) {
                val ks = subj.keys()
                while (ks.hasNext()) { val k = ks.next()
                    if (!picked.has(k) || isJunkValue(picked.opt(k)) || (k == "cover" && !coverValid(picked)))
                        if (!isJunkValue(subj.opt(k))) picked.put(k, subj.opt(k)) }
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
            http.get("$WEB_HOST/wefeed-h5api-bff/subject/play?$q", allowRedirects = false, headers = mapOf(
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

    private fun subjectsWithRaw(node: JSONObject?): Pair<List<JSONObject>, Int> {
        node ?: return emptyList<JSONObject>() to 0
        val out = mutableListOf<JSONObject>()
        var maxField = 0; var fieldTotal = 0; var resultsTotal = 0
        fun addAll(arr: JSONArray?) {
            if (arr == null || out.size >= 5000) return
            val objs = arr.objects(5000 - out.size)
            maxField = maxOf(maxField, objs.size); fieldTotal += objs.size
            out += objs
        }
        addAll(node.optJSONArray("subjectList"))
        addAll(node.optJSONArray("subjects"))
        addAll(node.optJSONArray("items"))
        if (out.size < 5000) for (r in node.optJSONArray("results")?.objects(5000).orEmpty()) {
            if (out.size >= 5000) break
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
                        ((isJunkValue(prev.opt(key)) ||
                            (key == "cover" && !coverValid(prev)) ||
                            prev.optJSONObject(key)?.let { obj ->
                                obj.optString("url").isBlank() &&
                                    (o.optJSONObject(key)?.optString("url")?.isNotBlank() == true || o.optString(key).startsWith("http"))
                            } == true ||
                            prev.optJSONArray(key)?.let { arr ->
                                arr.length() <= 8 && (0 until arr.length()).all { isJunkValue(arr.opt(it)) }
                            } == true) &&
                            !isJunkValue(o.opt(key)))) {
                        prev.put(key, o.opt(key))
                    }
                }
            }
        }
        return ordered to maxOf(ordered.size, maxField, if (resultsTotal > 0 && fieldTotal == resultsTotal && ordered.size >= 10) resultsTotal else 0)
    }

    private fun coverValid(o: JSONObject): Boolean =
        validHttpUrl((o.opt("cover") as? String) ?: "") ||
            validHttpUrl((o.optJSONObject("cover")?.opt("url") as? String) ?: "")

    private fun JSONArray.objects(limit: Int = 10000): List<JSONObject> {
        if (limit <= 0) return emptyList()
        val out = ArrayList<JSONObject>(minOf(limit, length()))
        for (i in 0 until minOf(length(), 10000)) {
            optJSONObject(i)?.let { out += it }
            if (out.size >= limit) break
        }
        return out
    }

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
        if (strictWestern) { val countryNorm = country.replace("-", " ").replace("_", " "); return westernRegexes.any { it.containsMatchIn(countryNorm) } }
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
        val cover = (optJSONObject("cover")?.opt("url") as? String)?.takeIf { validHttpUrl(it) } ?: (opt("cover") as? String)?.takeIf { validHttpUrl(it) }
        val year = yearRegex.find(optString("releaseDate").take(64))?.value?.toIntOrNull()?.takeIf { it in 1800..2100 }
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
        val resp = http.get(
            "https://h5-api.aoneroom.com/wefeed-h5api-bff/subject/recommend?subjectId=${Uri.encode(id)}",
            headers = mapOf("User-Agent" to "Mozilla/5.0"),
            allowRedirects = false,
        )
        if (resp.code != 200) { resp.body?.close(); return emptyList() }
        val text = resp.body.stringCapped()
        if (!jsonDepthOk(text)) return emptyList()
        val seenRec = mutableSetOf<String>()
        val recItems = pickData(JSONObject(text))?.optJSONArray("movieItems")?.objects(2000).orEmpty()
        val recById = linkedMapOf<String, JSONObject>()
        for (item in recItems) {
            if (recById.size >= 500) break
            val k = cleanId(item.optString("id")) ?: continue
            val prev = recById[k]
            if (prev == null) recById[k] = item else {
                listOf("name", "title", "countryName", "genre", "cover", "tag", "subjectType").forEach { f ->
                    if ((isJunkValue(prev.opt(f)) || (f == "cover" && !coverValid(prev))) && !isJunkValue(item.opt(f))) prev.put(f, item.opt(f))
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
            val poster = (item.opt("cover") as? String)?.takeIf { validHttpUrl(it) } ?: (item.optJSONObject("cover")?.opt("url") as? String)?.takeIf { validHttpUrl(it) }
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

    override suspend fun getMainPage(pageIn: Int, request: MainPageRequest): HomePageResponse {
        val page = pageIn.coerceIn(1, 1000)
        val (kind, value) = request.data.split(":", limit = 2).let { it[0] to it.getOrElse(1) { "" } }
        val onlyType = when {
            kind == "genre" -> TvType.Movie
            kind == "list" && value.startsWith("1") -> TvType.Movie
            kind == "list" && value.startsWith("2") -> TvType.TvSeries
            else -> null
        }
        val strictWestern = kind == "ranking" && value == "5307082080063488480"
        val (raw, rawCount) = when (kind) {
            "keyword" -> subjectsWithRaw(
                dataOf(
                    "/wefeed-mobile-bff/subject-api/search/v2", "POST",
                    JSONObject().put("page", page).put("perPage", 20).put("keyword", value).toString()
                )
            )
            "ranking" -> subjectsWithRaw(
                dataOf("/wefeed-mobile-bff/tab/ranking-list?tabId=0&categoryType=$value&page=$page&perPage=20")
            )
            else -> {
                val channelId = if (kind == "genre") "1" else value.substringAfter("|", value).ifBlank { "1" }
                val body = JSONObject()
                    .put("page", page).put("perPage", 20)
                    .put("channelId", channelId)
                    .put("classify", "All").put("country", "All")
                    .put("year", "All").put("genre", if (kind == "genre") value else "All").put("sort", "Latest")
                    .toString()
                subjectsWithRaw(dataOf("/wefeed-mobile-bff/subject-api/list", "POST", body))
            }
        }
        val sorted = if (kind == "list" || kind == "genre") raw.map { it to (it.optString("releaseDate").take(64).trim().takeIf { d -> d.length >= 8 && d[0].isDigit() }?.split("-")?.joinToString("-") { p -> p.padStart(2, '0') } ?: "") }.sortedByDescending { it.second }.map { it.first } else raw
        val mapped = sorted.asSequence().mapNotNull { it.toSearchResponse(onlyType, filterContent = true, strictWestern = strictWestern) }
            .distinctBy { it.url }.take(200).toList()
        val list = if (kind == "keyword") {
            val kw = Regex("(?i)\\b" + Regex.escape(value) + "\\b")
            mapped.sortedByDescending { kw.containsMatchIn(it.name) }
        } else mapped

        // hasNext from the raw page size: a full page that filters down to
        // empty must not stop pagination.
        return newHomePageResponse(listOf(HomePageList(request.name, list)), hasNext = page < 1000 && maxOf(raw.size, rawCount) >= 20)
    }

    override suspend fun search(query: String, pageIn: Int): SearchResponseList {
        val page = pageIn.coerceIn(1, 1000)
        val body = JSONObject()
            .put("page", page).put("perPage", 20).put("keyword", query)
            .toString()
        val (raw, rawCount) = subjectsWithRaw(dataOf("/wefeed-mobile-bff/subject-api/search/v2", "POST", body))
        val list = raw.asSequence().mapNotNull { it.toSearchResponse(filterContent = true) }
            .distinctBy { it.url }.take(200).toList()
        return list.toNewSearchResponseList(hasNext = page < 1000 && maxOf(raw.size, rawCount) >= 20)
    }

    override suspend fun load(url: String): LoadResponse {
        val raw = url.substringBefore("|").trim()
        val id = if (raw.contains("://") || raw.contains("/"))
            ID_DIGITS_RE.find(raw)?.value ?: raw else raw
        if (id.isBlank()) throw IllegalArgumentException("MovieBoxHD: id kosong")
        val root = request("/wefeed-mobile-bff/subject-api/get?subjectId=${Uri.encode(id)}")
        val data = root.optJSONObject("data")?.takeIf { (it.optString("title").isNotBlank() && !it.optString("title").trim().let { v -> v.equals("null", true) || v.equals("undefined", true) }) || (it.optString("name").isNotBlank() && !it.optString("name").trim().let { v -> v.equals("null", true) || v.equals("undefined", true) }) }
            ?: root.optJSONObject("subject") ?: root.optJSONObject("data") ?: JSONObject()
        (if (data === root.optJSONObject("subject")) root.optJSONObject("data") else root.optJSONObject("subject"))?.let { subj ->
            if (subj !== data) {
                val ks = subj.keys()
                while (ks.hasNext()) { val k = ks.next(); if (!data.has(k) || isJunkValue(data.opt(k)) || (k == "cover" && !coverValid(data))) if (!isJunkValue(subj.opt(k))) data.put(k, subj.opt(k)) }
            }
        }
        var altDetail: JSONObject? = null
        dataOfOrNull("/wefeed-mobile-bff/subject-api/get?subjectId=${Uri.encode(id)}&detail=1")?.also { altDetail = it }?.let { alt ->
            val ks = alt.keys()
            while (ks.hasNext()) { val k = ks.next()
                if (!data.has(k) || isJunkValue(data.opt(k)) || (k == "cover" && !coverValid(data))) if (!isJunkValue(alt.opt(k))) data.put(k, alt.opt(k)) }
        }
        val titleRaw = data.optString("title").trim().takeIf { !it.let { v -> v.equals("null", true) || v.equals("undefined", true) } }.orEmpty().ifBlank { data.optString("name").trim().takeIf { !it.let { v -> v.equals("null", true) || v.equals("undefined", true) } }.orEmpty() }.take(1000)
        // Strip a trailing " [tag]" only; "[REC]" is a real title.
        val trimmedTitle = titleRaw.trim()
        val title = (if (trimmedTitle.endsWith("]") && trimmedTitle.contains(" ["))
            trimmedTitle.substringBeforeLast(" [") else trimmedTitle).trim()
            .ifBlank { trimmedTitle }
        if (title.isBlank()) throw Exception("MovieBoxHD: judul tidak ditemukan (id=$id)")
        val plot = data.optString("description").takeIf { !it.trim().let { v -> v.equals("null", true) || v.equals("undefined", true) } }.orEmpty().take(20000)
        val releaseDate = data.optString("releaseDate").take(64)
        val year = yearRegex.find(releaseDate)?.value?.toIntOrNull()?.takeIf { it in 1800..2100 }
        val tags = data.optString("genre").takeIf { !it.trim().let { v -> v.equals("null", true) || v.equals("undefined", true) } }.orEmpty().trim().take(1000).split(",", "/", "|", ";", "&").map { it.trim().take(50) }.filter { it.isNotEmpty() && !it.let { v -> v.equals("null", true) || v.equals("undefined", true) } }.distinctBy { it.lowercase(Locale.ROOT) }.take(20)
        val poster = (data.optJSONObject("cover")?.opt("url") as? String)?.takeIf { validHttpUrl(it) } ?: (data.opt("cover") as? String)?.takeIf { validHttpUrl(it) }
        val isSeries = data.optInt("subjectType", 1) in listOf(2, 7) || data.optString("subjectType").contains("serie", true) || data.optString("subjectType").let { v -> v.equals("tv", true) || v.equals("tvseries", true) || v.equals("tv_series", true) || v.equals("tv series", true) || v.equals("tv-show", true) || v.equals("tv_show", true) || v.equals("tv show", true) }
        val score = data.optString("imdbRatingValue").trim().take(20).let { v -> val n = v.substringBefore("/").substringBefore("%").trim().replace(",", ".").toDoubleOrNull(); if ((v.replace(" ", "").contains("/100") || v.replace(" ", "").let { it.contains("/5") && !it.contains("/50") } || v.contains("%")) && n != null) if (v.replace(" ", "").let { it.contains("/5") && !it.contains("/50") } && !v.replace(" ", "").contains("/100")) n * 2 else n / 10 else n }
            ?.takeIf { it in 0.1..10.0 }?.let { Score.from10(it.toString()) }
        val actors = data.optJSONArray("staffList")?.objects(2000)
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
                if (altDubs.objects(1).isNotEmpty()) {
                    val bySid = linkedMapOf<String, JSONObject>()
                    listOf(data.optJSONArray("dubs"), altDubs).forEach { arr ->
                        arr?.objects(64)?.forEach { d ->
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
        data.optJSONArray("dubs")?.objects(128)?.sortedByDescending { it.optBoolean("original") }?.forEach { dub ->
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
            val rawList = res.optJSONArray("list")
            val pageItems = rawList?.objects() ?: emptyList()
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
            if ((rawList?.length() ?: 0) == 0) break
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
                    val rawList = res.optJSONArray("list")
                    val pageItems = rawList?.objects() ?: emptyList()
                    items += pageItems.take(10000 - items.size)
                    if ((rawList?.length() ?: 0) == 0) break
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
        DURATION_RE_1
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
        DURATION_RE_2.find(value.trim())?.let { m ->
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
        DURATION_RE_3.find(value)?.let { hours ->
            val h = hours.groupValues[1].toDoubleOrNull() ?: return null
            // "2h45" and "2h 45m" both carry the minutes after the hour.
            val rest = value.substring(hours.range.last + 1)
            val secAfter = DURATION_RE_4.find(rest)
            if (secAfter != null) {
                val secs = secAfter.groupValues[1].toLongOrNull() ?: 0
                return (h * 60 + (secs + 59) / 60).toLong().takeIf { it in 1..100000 }?.toInt()
            }
            val minutes = DURATION_RE_5.find(rest)?.groupValues?.get(1)?.toLongOrNull() ?: 0
            return (h * 60 + minutes).toLong().takeIf { it in 1..100000 }?.toInt()
        }
        // Seconds-only durations round up to a minute, not 45 minutes.
        DURATION_RE_6.find(value.trim())?.let { sec ->
            val v = sec.groupValues[1].toLongOrNull() ?: return null
            return ((v + 59) / 60).takeIf { it in 1..100000 }?.toInt()
        }
        if (value.contains(":")) return null
        return DURATION_RE_7.find(value)?.groupValues?.get(1)?.toDoubleOrNull()?.let { kotlin.math.ceil(it).toLong() }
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
            hostLow in BLOCKED_HOST_EXACT_SET ||
            hostLow in BLOCKED_HOST_SUFFIX_SET || BLOCKED_HOST_DOTTED.any { hostLow.endsWith(it) } ||
            generateSequence(hostLow.indexOf('.')) { i -> hostLow.indexOf('.', i + 1).takeIf { it >= 0 } }
                .any { hostLow.substring(it + 1) in BLOCKED_HOST_SUFFIX_SET } ||
            BLOCKED_HOST_PREFIX.any { hostLow.startsWith(it) } ||
            BLOCKED_TLD_SUFFIX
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
            val streams = ((play.optJSONArray("streams")?.objects(2000) ?: emptyList()) +
                (play.optJSONObject("data")?.optJSONArray("streams")?.objects(2000) ?: emptyList()))
                .filter { isPlayableUrl(it.optString("url")) }.map { it to qualityOf(it.optString("resolutions")) }.sortedByDescending { it.second }.map { it.first }.groupBy { listOf(it.optString("url"), it.optString("signCookie").takeIf { c -> c.isNotBlank() && !c.let { v -> v.equals("null", true) || v.equals("undefined", true) } && c.length <= 4096 && c.all { ch -> ch.code == 9 || ch.code in 32..126 } } ?: "") }
                .values.take(2000).map { group ->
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
                        if (alt.optJSONArray("dubs")?.objects(1)?.isNotEmpty() == true) {
                            val bySid = linkedMapOf<String, JSONObject>()
                            listOf(cur, alt).forEach { src ->
                                src.optJSONArray("dubs")?.objects(64)?.forEach { d ->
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
        detail?.optJSONArray("dubs")?.objects(128)?.sortedByDescending { it.optBoolean("original") }?.forEach { dub ->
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
            webPlay(id, season, episode, detailPath)?.optJSONArray("streams")?.objects(2000)
                ?.filter { isPlayableUrl(it.optString("url")) }?.map { it to qualityOf(it.optString("resolutions")) }?.sortedByDescending { it.second }?.map { it.first }?.groupBy { listOf(it.optString("url"), it.optString("signCookie").takeIf { c -> c.isNotBlank() && !c.let { v -> v.equals("null", true) || v.equals("undefined", true) } && c.length <= 4096 && c.all { ch -> ch.code == 9 || ch.code in 32..126 } } ?: "") }
                ?.values?.take(2000)?.map { g -> g.maxBy { st -> qualityOf(st.optString("resolutions")) } }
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
                    val webCookie = webCookieKey.takeIf { it.isNotBlank() }
                    val webHeaders = if (webCookie != null) mapOf("Referer" to "$WEB_HOST/", "Cookie" to webCookie) else mapOf("Referer" to "$WEB_HOST/")
                    callback(newVideoLink(link, quality, webHeaders, dubTag(id)))
                    found = true
                }
            }
        }

        var detectorLinks = 0
        var detectorScanned = 0
        val wantedEp = listOf(episode, season * 100 + episode, season * 10000 + episode)
        run detectorScan@{
        detail?.optJSONArray("resourceDetectors")?.objects()?.forEach { detector ->
            if (detectorLinks >= 2500 || detectorScanned >= 20000) return@detectorScan
            detector.optJSONArray("resolutionList")?.objects()?.forEach { res ->
                if (detectorLinks >= 2500 || ++detectorScanned > 20000) return@detectorScan
                val resEpisode = (res.optInt("episode", 0).takeIf { it > 0 } ?: res.optInt("ep", 0))
                val resSeason = res.optInt("se", 0)
                // Episode may be plain (5), season*100+ep (205) or
                // season*10000+ep (20005); 0 means unknown.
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
            val direct = if (season == 0 && episode == 0 && detectorLinks < 2500) detector.optString("downloadUrl").takeIf { isPlayableUrl(it) } else null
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
                val rawList = resData.optJSONArray("list")
                val pageItems = rawList?.objects().orEmpty()
                if ((rawList?.length() ?: 0) == 0) break
                list += pageItems.take(10000 - list.size)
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

    private fun linkTypeOf(url: String): ExtractorLinkType? {
        // Path only, case-insensitive: query strings must not fake a type.
        val path = url.substringBefore("?").substringBefore("#").lowercase(Locale.ROOT)
        return when {
            path.endsWith(".mpd") -> ExtractorLinkType.DASH
            path.endsWith(".m3u8") -> ExtractorLinkType.M3U8
            path.endsWith(".mp4") || path.endsWith(".mkv") -> ExtractorLinkType.VIDEO
            else -> INFER_TYPE
        }
    }

    private suspend fun newVideoLink(url: String, quality: Int, headers: Map<String, String> = emptyMap(), dub: String = "") = newExtractorLink(
        source = name,
        name = "$name ${if (quality in 1..4320) "${quality}p" else "auto"}$dub",
        url = url,
        type = linkTypeOf(url),
    ) {
        // api6 CDN 429s with Referer; H5 series CDN requires movie-box.co Referer.
        this.quality = if (quality in 1..4320) quality else Qualities.Unknown.value
        if (headers.isNotEmpty()) this.headers = headers
    }

    private suspend fun newSignedStream(url: String, quality: Int, signCookie: String, dub: String = "") = newExtractorLink(
        source = name,
        name = "$name stream ${if (quality in 1..4320) "${quality}p" else "auto"}$dub".trim(),
        url = url,
        type = linkTypeOf(url),
    ) {
        this.quality = if (quality in 1..4320) quality else Qualities.Unknown.value
        if (signCookie.isNotBlank()) this.headers = mapOf("Cookie" to signCookie)
    }
}
