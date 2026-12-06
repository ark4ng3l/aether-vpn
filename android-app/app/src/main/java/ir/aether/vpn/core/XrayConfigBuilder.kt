package ir.aether.vpn.core

import org.json.JSONArray
import org.json.JSONObject
import java.net.URI
import java.net.URLDecoder

data class ProxyNode(
    val uri: String,
    val protocol: String,
    val remark: String,
    val host: String,
    val port: Int,
    val uuid: String = "",
    val network: String = "tcp",
    val security: String = "none",
    val sni: String = "",
    val hostHeader: String = "",
    val path: String = "/",
    val flow: String = "",
    val pbk: String = "",
    val sid: String = "",
    val fp: String = "chrome",
    val method: String = "aes-256-gcm",
    val password: String = "",
    val wgPublicKey: String = "",
    val wgAddress: String = "172.16.0.2/32",
    val wgReserved: List<Int> = listOf(0, 0, 0),
    val wgMtu: Int = 1280,
    val wgNoise: Boolean = true,
    var latencyMs: Long? = null
)

/**
 * Parses proxy URIs (`vless://`, `vmess://`, `trojan://`, `ss://`, `wireguard://`)
 * and emits Xray-core 26+ JSON with TUN inbound, TLS Fragment, and WARP-over-VLESS chaining.
 */
object XrayConfigBuilder {

    private fun decodeBase64Flexible(input: String, b64Decoder: (String) -> ByteArray): ByteArray {
        val norm = input.trim().replace('-', '+').replace('_', '/')
        val pad = (4 - norm.length % 4) % 4
        return b64Decoder(norm + "=".repeat(pad))
    }

    private fun parseQueryParams(rawQuery: String?): Map<String, String> {
        if (rawQuery.isNullOrBlank()) return emptyMap()
        val map = mutableMapOf<String, String>()
        for (pair in rawQuery.split('&')) {
            val idx = pair.indexOf('=')
            if (idx > 0) {
                val k = URLDecoder.decode(pair.substring(0, idx), "UTF-8")
                val v = URLDecoder.decode(pair.substring(idx + 1), "UTF-8")
                map[k] = v
            }
        }
        return map
    }

    fun parseUri(
        rawUri: String,
        b64Decoder: (String) -> ByteArray = { android.util.Base64.decode(it, android.util.Base64.DEFAULT) }
    ): ProxyNode? {
        val line = rawUri.trim()
        val lower = line.lowercase()
        return try {
            when {
                lower.startsWith("vmess://") -> {
                    val jsonStr = String(decodeBase64Flexible(line.substring(8), b64Decoder), Charsets.UTF_8)
                    val obj = JSONObject(jsonStr)
                    val host = obj.optString("add").trim()
                    val port = obj.optInt("port", 0)
                    if (host.isEmpty() || port !in 1..65535) return null
                    val tls = if (obj.optString("tls").equals("tls", ignoreCase = true)) "tls" else "none"
                    val sni = obj.optString("sni").ifBlank { obj.optString("host").ifBlank { host } }
                    ProxyNode(
                        uri = line,
                        protocol = "vmess",
                        remark = obj.optString("ps", "VMess").ifBlank { "VMess" },
                        host = host,
                        port = port,
                        uuid = obj.optString("id"),
                        network = obj.optString("net", "tcp").lowercase(),
                        security = tls,
                        sni = sni,
                        hostHeader = obj.optString("host", sni),
                        path = obj.optString("path", "/").ifBlank { "/" }
                    )
                }

                lower.startsWith("ss://") -> {
                    var body = line.substring(5)
                    var remark = "Shadowsocks"
                    val hashIdx = body.indexOf('#')
                    if (hashIdx >= 0) {
                        remark = URLDecoder.decode(body.substring(hashIdx + 1), "UTF-8").ifBlank { "Shadowsocks" }
                        body = body.substring(0, hashIdx)
                    }
                    val noQuery = body.substringBefore('?')
                    val userAndHost = if (noQuery.contains('@')) {
                        val at = noQuery.lastIndexOf('@')
                        val creds = String(decodeBase64Flexible(noQuery.substring(0, at), b64Decoder), Charsets.UTF_8)
                        creds to noQuery.substring(at + 1)
                    } else {
                        val decoded = String(decodeBase64Flexible(noQuery, b64Decoder), Charsets.UTF_8)
                        val at = decoded.lastIndexOf('@')
                        if (at < 0) return null
                        decoded.substring(0, at) to decoded.substring(at + 1)
                    }
                    val colonCred = userAndHost.first.indexOf(':')
                    val colonHost = userAndHost.second.lastIndexOf(':')
                    if (colonCred < 0 || colonHost < 0) return null
                    val host = userAndHost.second.substring(0, colonHost).trim('[', ']')
                    val port = userAndHost.second.substring(colonHost + 1).toInt()
                    ProxyNode(
                        uri = line,
                        protocol = "ss",
                        remark = remark,
                        host = host,
                        port = port,
                        method = userAndHost.first.substring(0, colonCred),
                        password = userAndHost.first.substring(colonCred + 1)
                    )
                }

                lower.startsWith("vless://") || lower.startsWith("trojan://") || lower.startsWith("wireguard://") -> {
                    val uri = URI(line)
                    val proto = uri.scheme.lowercase()
                    val host = uri.host ?: return null
                    val port = if (uri.port > 0) uri.port else if (proto == "wireguard") 2408 else 443
                    val qp = parseQueryParams(uri.rawQuery)
                    val remark = uri.rawFragment?.let { URLDecoder.decode(it, "UTF-8") }?.ifBlank { proto.uppercase() }
                        ?: proto.uppercase()
                    val user = uri.rawUserInfo?.let { URLDecoder.decode(it, "UTF-8") } ?: ""

                    if (proto == "wireguard") {
                        val reserved = (qp["reserved"] ?: "0,0,0")
                            .split(',')
                            .mapNotNull { it.trim().toIntOrNull() }
                            .take(3)
                            .ifEmpty { listOf(0, 0, 0) }
                        ProxyNode(
                            uri = line,
                            protocol = "wireguard",
                            remark = remark,
                            host = host,
                            port = port,
                            uuid = user,
                            wgPublicKey = qp["publickey"] ?: "",
                            wgAddress = qp["address"] ?: "172.16.0.2/32",
                            wgReserved = reserved,
                            wgMtu = qp["mtu"]?.toIntOrNull() ?: 1280,
                            wgNoise = qp.containsKey("wnoise")
                        )
                    } else {
                        val sec = (qp["security"] ?: "none").lowercase()
                        val net = (qp["type"] ?: "tcp").lowercase()
                        val sni = qp["sni"] ?: host
                        ProxyNode(
                            uri = line,
                            protocol = proto,
                            remark = remark,
                            host = host,
                            port = port,
                            uuid = user,
                            network = net,
                            security = sec,
                            sni = sni,
                            hostHeader = qp["host"] ?: sni,
                            path = qp["path"]?.ifBlank { "/" } ?: "/",
                            flow = qp["flow"] ?: "",
                            pbk = qp["pbk"] ?: "",
                            sid = qp["sid"] ?: "",
                            fp = qp["fp"] ?: "chrome"
                        )
                    }
                }

                else -> null
            }
        } catch (_: Exception) {
            null
        }
    }

    fun parseSubscriptionText(
        rawBody: String,
        b64Decoder: (String) -> ByteArray = { android.util.Base64.decode(it, android.util.Base64.DEFAULT) }
    ): List<ProxyNode> {
        val trimmed = rawBody.trim()
        if (trimmed.isEmpty()) return emptyList()
        val lines = trimmed.lines().map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") }
        val resolvedLines = if (lines.take(5).any { it.contains("://") }) {
            lines
        } else {
            val decoded = String(decodeBase64Flexible(trimmed, b64Decoder), Charsets.UTF_8)
            decoded.lines().map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") }
        }
        return resolvedLines.mapNotNull { parseUri(it, b64Decoder) }
    }

    fun buildNodeOutbound(
        node: ProxyNode,
        tag: String = "proxy",
        cleanCdnIp: String = "",
        dialerProxy: String? = null
    ): JSONObject {
        val effHost = if (
            cleanCdnIp.isNotBlank() &&
            node.security == "tls" &&
            node.network in setOf("ws", "xhttp", "grpc", "httpupgrade")
        ) cleanCdnIp else node.host

        if (node.protocol == "wireguard") {
            val addrs = JSONArray()
            node.wgAddress.split(',').map { it.trim() }.filter { it.isNotEmpty() }.forEach { a ->
                addrs.put(if (a.contains('/')) a else if (a.contains(':')) "$a/128" else "$a/32")
            }
            val peer = JSONObject()
                .put("publicKey", node.wgPublicKey)
                .put("endpoint", "${node.host}:${node.port}")
                .put("keepAlive", 25)
            val resArr = JSONArray().apply { node.wgReserved.forEach { put(it) } }
            val settings = JSONObject()
                .put("secretKey", node.uuid)
                .put("address", addrs)
                .put("peers", JSONArray().put(peer))
                .put("reserved", resArr)
                .put("mtu", node.wgMtu)
            if (node.wgNoise && dialerProxy == null) {
                settings.put("wnoise", "quic")
                settings.put("wnoisecount", "10-15")
                settings.put("wnoisedelay", "10-20")
                settings.put("wpayloadsize", "5-10")
            }
            return JSONObject().apply {
                put("tag", tag)
                put("protocol", "wireguard")
                put("settings", settings)
                if (dialerProxy != null) {
                    put("streamSettings", JSONObject().put("sockopt", JSONObject().put("dialerProxy", dialerProxy)))
                }
            }
        }

        val stream = JSONObject()
            .put("network", node.network)
            .put("security", node.security)

        if (node.security == "tls") {
            stream.put("tlsSettings", JSONObject().put("serverName", node.sni).put("fingerprint", node.fp))
        } else if (node.security == "reality") {
            stream.put(
                "realitySettings",
                JSONObject()
                    .put("serverName", node.sni)
                    .put("fingerprint", node.fp)
                    .put("publicKey", node.pbk)
                    .put("shortId", node.sid)
                    .put("spiderX", "/")
            )
        }

        when (node.network) {
            "ws" -> stream.put(
                "wsSettings",
                JSONObject().put("path", node.path).put("headers", JSONObject().put("Host", node.hostHeader))
            )
            "xhttp", "splithttp" -> stream.put(
                "xhttpSettings",
                JSONObject().put("path", node.path).put("host", node.hostHeader)
            )
            "grpc" -> stream.put("grpcSettings", JSONObject().put("serviceName", node.path.trimStart('/')))
        }

        if (dialerProxy != null) {
            stream.put("sockopt", JSONObject().put("dialerProxy", dialerProxy))
        }

        val out = JSONObject().put("tag", tag)
        when (node.protocol) {
            "vless" -> {
                val user = JSONObject().put("id", node.uuid).put("encryption", "none")
                if (node.flow.isNotEmpty()) user.put("flow", node.flow)
                out.put("protocol", "vless")
                out.put(
                    "settings",
                    JSONObject().put(
                        "vnext",
                        JSONArray().put(JSONObject().put("address", effHost).put("port", node.port).put("users", JSONArray().put(user)))
                    )
                )
                out.put("streamSettings", stream)
            }
            "vmess" -> {
                val user = JSONObject().put("id", node.uuid).put("alterId", 0).put("security", "auto")
                out.put("protocol", "vmess")
                out.put(
                    "settings",
                    JSONObject().put(
                        "vnext",
                        JSONArray().put(JSONObject().put("address", effHost).put("port", node.port).put("users", JSONArray().put(user)))
                    )
                )
                out.put("streamSettings", stream)
            }
            "trojan" -> {
                out.put("protocol", "trojan")
                out.put(
                    "settings",
                    JSONObject().put(
                        "servers",
                        JSONArray().put(JSONObject().put("address", effHost).put("port", node.port).put("password", node.uuid))
                    )
                )
                out.put("streamSettings", stream)
            }
            "ss" -> {
                out.put("protocol", "shadowsocks")
                out.put(
                    "settings",
                    JSONObject().put(
                        "servers",
                        JSONArray().put(
                            JSONObject()
                                .put("address", node.host)
                                .put("port", node.port)
                                .put("method", node.method)
                                .put("password", node.password)
                        )
                    )
                )
            }
        }
        return out
    }

    fun buildXrayJson(
        node: ProxyNode,
        enableTun: Boolean = true,
        fragmentEnabled: Boolean = true,
        cleanCdnIp: String = "",
        chainWarpNode: ProxyNode? = null
    ): String {
        val inbounds = JSONArray()
        inbounds.put(
            JSONObject()
                .put("tag", "socks")
                .put("port", 10808)
                .put("listen", "127.0.0.1")
                .put("protocol", "socks")
                .put("settings", JSONObject().put("auth", "noauth").put("udp", true).put("userLevel", 8))
        )
        if (enableTun) {
            inbounds.put(
                JSONObject()
                    .put("tag", "tun")
                    .put("protocol", "tun")
                    .put("settings", JSONObject().put("name", "xray0").put("MTU", 1280).put("userLevel", 8))
                    .put(
                        "sniffing",
                        JSONObject().put("enabled", true).put("destOverride", JSONArray().put("http").put("tls").put("quic"))
                    )
            )
        }

        val outbounds = JSONArray()
        var useFrag = false

        if (chainWarpNode != null && node.protocol != "wireguard") {
            val needFrag = fragmentEnabled && node.security == "tls"
            useFrag = needFrag
            val relayOut = buildNodeOutbound(node, tag = "relay", cleanCdnIp = cleanCdnIp, dialerProxy = if (needFrag) "fragment" else null)
            val warpOut = buildNodeOutbound(chainWarpNode, tag = "proxy", dialerProxy = "relay")
            outbounds.put(warpOut)
            outbounds.put(relayOut)
        } else {
            val needFrag = fragmentEnabled && node.security == "tls"
            useFrag = needFrag
            outbounds.put(buildNodeOutbound(node, tag = "proxy", cleanCdnIp = cleanCdnIp, dialerProxy = if (needFrag) "fragment" else null))
        }

        if (useFrag) {
            outbounds.put(
                JSONObject()
                    .put("tag", "fragment")
                    .put("protocol", "freedom")
                    .put(
                        "settings",
                        JSONObject().put("domainStrategy", "AsIs").put(
                            "fragment",
                            JSONObject().put("packets", "tlshello").put("length", "10-20").put("interval", "10-20")
                        )
                    )
                    .put("streamSettings", JSONObject().put("sockopt", JSONObject().put("tcpKeepAliveIdle", 100).put("tcpNoDelay", true)))
            )
        }

        outbounds.put(JSONObject().put("tag", "direct").put("protocol", "freedom"))
        outbounds.put(JSONObject().put("tag", "block").put("protocol", "blackhole"))

        val rules = JSONArray()
            .put(JSONObject().put("type", "field").put("domain", JSONArray().put("regexp:.*\\.ir$")).put("outboundTag", "direct"))
            .put(
                JSONObject()
                    .put("type", "field")
                    .put("ip", JSONArray().put("127.0.0.0/8").put("10.0.0.0/8").put("172.16.0.0/12").put("192.168.0.0/16"))
                    .put("outboundTag", "direct")
            )

        val root = JSONObject()
            .put("stats", JSONObject())
            .put("log", JSONObject().put("loglevel", "warning"))
            .put(
                "policy",
                JSONObject().put(
                    "system",
                    JSONObject().put("statsOutboundUplink", true).put("statsOutboundDownlink", true)
                )
            )
            .put("inbounds", inbounds)
            .put("outbounds", outbounds)
            .put("routing", JSONObject().put("domainStrategy", "AsIs").put("rules", rules))

        return root.toString(2)
    }
}
