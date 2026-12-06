package ir.aether.vpn

import ir.aether.vpn.core.XrayConfigBuilder
import ir.aether.vpn.crypto.X25519KeyGen
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class ConfigBuilderTest {

    private fun hexToBytes(hex: String): ByteArray {
        return ByteArray(hex.length / 2) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
    }

    private fun bytesToHex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }

    @Test
    fun testX25519OfficialRfc7748Vector() {
        // RFC 7748 Section 5.2 test vector
        val scalar = hexToBytes("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
        val uCoord = hexToBytes("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
        val expected = "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
        val actual = bytesToHex(X25519KeyGen.scalarMult(scalar, uCoord))
        assertEquals(expected, actual)
    }

    @Test
    fun testVlessAndChainWarpConfigGeneration() {
        val b64Dec: (String) -> ByteArray = { Base64.getDecoder().decode(it) }
        val vless = "vless://11111111-2222-3333-4444-555555555555@cdn.example.com:443" +
            "?security=tls&type=ws&sni=cdn.example.com&host=cdn.example.com&path=%2Fws#CF-Node"
        val warp = "wireguard://AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=@162.159.192.70:894" +
            "?publickey=bmXOC%2BF1FxEMF9dyiK2H5%2F1SUtzH0JuVo51h2wPfgyo%3D&address=172.16.0.2%2F32&reserved=197,248,149&wnoise=quic#WARP"

        val vlessNode = XrayConfigBuilder.parseUri(vless, b64Dec)
        val warpNode = XrayConfigBuilder.parseUri(warp, b64Dec)
        assertNotNull(vlessNode)
        assertNotNull(warpNode)

        val jsonStr = XrayConfigBuilder.buildXrayJson(
            node = vlessNode!!,
            enableTun = true,
            fragmentEnabled = true,
            cleanCdnIp = "104.16.132.229",
            chainWarpNode = warpNode
        )
        val root = JSONObject(jsonStr)
        val inbounds = root.getJSONArray("inbounds")
        assertEquals("tun", inbounds.getJSONObject(1).getString("protocol"))

        val outbounds = root.getJSONArray("outbounds")
        // First outbound is WARP chained via dialerProxy="relay"
        assertEquals("wireguard", outbounds.getJSONObject(0).getString("protocol"))
        assertEquals(
            "relay",
            outbounds.getJSONObject(0).getJSONObject("streamSettings").getJSONObject("sockopt").getString("dialerProxy")
        )
        // Relay uses clean CDN IP and fragment dialerProxy
        assertEquals(
            "104.16.132.229",
            outbounds.getJSONObject(1).getJSONObject("settings").getJSONArray("vnext").getJSONObject(0).getString("address")
        )
        assertTrue(outbounds.getJSONObject(2).getJSONObject("settings").has("fragment"))
    }
}
