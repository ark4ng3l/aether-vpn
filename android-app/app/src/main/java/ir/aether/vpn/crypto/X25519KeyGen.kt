package ir.aether.vpn.crypto

import android.util.Base64
import java.math.BigInteger
import java.security.SecureRandom

/**
 * Pure RFC 7748 X25519 Curve25519 implementation compatible with all Android API levels (API 24+).
 */
object X25519KeyGen {
    private val P: BigInteger = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val A24 = BigInteger.valueOf(121665)
    private val BASE_POINT = ByteArray(32).apply { this[0] = 9 }

    private fun decodeLittleEndian(b: ByteArray): BigInteger {
        val rev = ByteArray(32)
        for (i in 0 until 32) {
            rev[31 - i] = b[i]
        }
        return BigInteger(1, rev)
    }

    private fun decodeUCoordinate(u: ByteArray): BigInteger {
        val copy = u.copyOf(32)
        copy[31] = (copy[31].toInt() and 0x7F).toByte()
        return decodeLittleEndian(copy)
    }

    private fun encodeLittleEndian(n: BigInteger): ByteArray {
        val raw = n.mod(P).toByteArray()
        val out = ByteArray(32)
        for (i in 0 until 32) {
            val srcIdx = raw.size - 1 - i
            out[i] = if (srcIdx >= 0) raw[srcIdx] else 0
        }
        return out
    }

    private fun clampScalar(k: ByteArray): ByteArray {
        val clamped = k.copyOf(32)
        clamped[0] = (clamped[0].toInt() and 248).toByte()
        clamped[31] = (clamped[31].toInt() and 127).toByte()
        clamped[31] = (clamped[31].toInt() or 64).toByte()
        return clamped
    }

    fun scalarMult(scalarBytes: ByteArray, uBytes: ByteArray): ByteArray {
        val k = decodeLittleEndian(clampScalar(scalarBytes))
        val u = decodeUCoordinate(uBytes)
        var x1 = u
        var x2 = BigInteger.ONE
        var z2 = BigInteger.ZERO
        var x3 = u
        var z3 = BigInteger.ONE
        var swap = 0

        for (t in 254 downTo 0) {
            val kt = if (k.testBit(t)) 1 else 0
            swap = swap xor kt
            if (swap != 0) {
                val tx = x2; x2 = x3; x3 = tx
                val tz = z2; z2 = z3; z3 = tz
            }
            swap = kt

            val a = x2.add(z2).mod(P)
            val aa = a.multiply(a).mod(P)
            val b = x2.subtract(z2).mod(P)
            val bb = b.multiply(b).mod(P)
            val e = aa.subtract(bb).mod(P)
            val c = x3.add(z3).mod(P)
            val d = x3.subtract(z3).mod(P)
            val da = d.multiply(a).mod(P)
            val cb = c.multiply(b).mod(P)

            val daPlusCb = da.add(cb).mod(P)
            val daMinusCb = da.subtract(cb).mod(P)
            x3 = daPlusCb.multiply(daPlusCb).mod(P)
            z3 = x1.multiply(daMinusCb.multiply(daMinusCb).mod(P)).mod(P)
            x2 = aa.multiply(bb).mod(P)
            z2 = e.multiply(aa.add(A24.multiply(e).mod(P)).mod(P)).mod(P)
        }
        if (swap != 0) {
            x2 = x3
            z2 = z3
        }
        val res = x2.multiply(z2.modPow(P.subtract(BigInteger.TWO), P)).mod(P)
        return encodeLittleEndian(res)
    }

    data class KeyPairB64(val privateKeyB64: String, val publicKeyB64: String)

    fun generateKeyPair(encodeFn: (ByteArray) -> String = { Base64.encodeToString(it, Base64.NO_WRAP) }): KeyPairB64 {
        val priv = ByteArray(32)
        SecureRandom().nextBytes(priv)
        val clamped = clampScalar(priv)
        val pub = scalarMult(clamped, BASE_POINT)
        return KeyPairB64(encodeFn(clamped), encodeFn(pub))
    }
}
