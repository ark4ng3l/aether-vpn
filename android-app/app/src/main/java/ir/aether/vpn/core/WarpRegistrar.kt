package ir.aether.vpn.core

import android.util.Base64
import ir.aether.vpn.crypto.X25519KeyGen
import org.json.JSONObject
import java.io.OutputStreamWriter
import java.net.HttpURLConnection
import java.net.InetSocketAddress
import java.net.URL
import java.net.URLEncoder
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

object WarpRegistrar {

    fun registerWarp(endpoint: String = "188.114.96.1:2408"): ProxyNode {
        val kp = X25519KeyGen.generateKeyPair()
        val sdf = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }
        val body = JSONObject()
            .put("key", kp.publicKeyB64)
            .put("install_id", "")
            .put("fcm_token", "")
            .put("tos", sdf.format(Date()))
            .put("model", "Android")
            .put("serial_number", "")
            .put("locale", "en_US")
            .toString()

        val conn = (URL("https://api.cloudflareclient.com/v0a2158/reg").openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            connectTimeout = 9000
            readTimeout = 9000
            doOutput = true
            setRequestProperty("Content-Type", "application/json; charset=UTF-8")
            setRequestProperty("User-Agent", "okhttp/3.12.1")
        }
        OutputStreamWriter(conn.outputStream, Charsets.UTF_8).use { it.write(body) }
        val respText = conn.inputStream.bufferedReader().readText()
        val reg = JSONObject(respText)
        val cfg = reg.getJSONObject("config")
        val peer0 = cfg.getJSONArray("peers").getJSONObject(0)
        val cfPub = peer0.optString("public_key", "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=")
        val addrs = cfg.getJSONObject("interface").getJSONObject("addresses")
        val v4 = addrs.optString("v4", "172.16.0.2")
        val v6 = addrs.optString("v6", "")
        val addrStr = if (v6.isNotEmpty()) "$v4/32,$v6/128" else "$v4/32"

        val clientId = cfg.optString("client_id", "")
        val reserved = decodeReserved(clientId)
        val resStr = reserved.joinToString(",")
        val uri = "wireguard://${URLEncoder.encode(kp.privateKeyB64, "UTF-8")}@$endpoint" +
            "?publickey=${URLEncoder.encode(cfPub, "UTF-8")}&address=${URLEncoder.encode(addrStr, "UTF-8")}" +
            "&reserved=$resStr&mtu=1280&wnoise=quic#%E2%9A%A1%20Aether%20WARP"

        val epParts = endpoint.split(':')
        return ProxyNode(
            uri = uri,
            protocol = "wireguard",
            remark = "⚡ Aether WARP ($endpoint)",
            host = epParts[0],
            port = epParts.getOrNull(1)?.toIntOrNull() ?: 2408,
            uuid = kp.privateKeyB64,
            wgPublicKey = cfPub,
            wgAddress = addrStr,
            wgReserved = reserved,
            wgMtu = 1280,
            wgNoise = true
        )
    }

    private fun decodeReserved(clientId: String): List<Int> {
        if (clientId.isBlank()) return listOf(0, 0, 0)
        return try {
            val raw = Base64.decode(clientId, Base64.DEFAULT)
            if (raw.size >= 3) listOf(raw[0].toInt() and 0xFF, raw[1].toInt() and 0xFF, raw[2].toInt() and 0xFF)
            else listOf(0, 0, 0)
        } catch (_: Exception) {
            listOf(0, 0, 0)
        }
    }

    data class CleanIpResult(val ip: String, val latencyMs: Long, val colo: String)

    fun scanCleanCdnIps(): List<CleanIpResult> {
        val candidates = listOf(
            "104.16.132.229", "104.16.133.229", "104.17.150.1", "104.18.20.1",
            "104.21.30.1", "172.67.70.1", "172.67.180.1", "188.114.96.1", "188.114.97.1"
        )
        val results = mutableListOf<CleanIpResult>()
        val factory = SSLSocketFactory.getDefault() as SSLSocketFactory
        for (ip in candidates) {
            try {
                val t0 = System.nanoTime()
                val sock = factory.createSocket() as SSLSocket
                sock.soTimeout = 1800
                sock.connect(InetSocketAddress(ip, 443), 1500)
                sock.startHandshake()
                sock.outputStream.write(
                    "GET /cdn-cgi/trace HTTP/1.1\r\nHost: speed.cloudflare.com\r\nConnection: close\r\n\r\n".toByteArray()
                )
                val resp = sock.inputStream.bufferedReader().readText()
                sock.close()
                val ms = (System.nanoTime() - t0) / 1_000_000
                if (resp.contains("200 OK") || resp.contains("colo=")) {
                    val colo = resp.lines().firstOrNull { it.startsWith("colo=") }?.substringAfter('=')?.trim() ?: "CF"
                    results.add(CleanIpResult(ip, ms, colo))
                }
            } catch (_: Exception) {
                // Skip blocked IP
            }
        }
        return results.sortedBy { it.latencyMs }
    }
}
