package com.example.data.network

import java.net.InetAddress
import java.util.Random

object IpGenerator {

    private val random = Random()

    fun parseIpList(content: String): List<String> {
        return content.lines()
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
    }

    fun getRandomIPv4s(cidrs: List<String>, count: Int = 500): List<String> {
        val ips = mutableSetOf<String>()
        val parsedRanges = cidrs.mapNotNull { parseIpv4Cidr(it) }
        if (parsedRanges.isEmpty()) return emptyList()

        var attempts = 0
        val maxAttempts = count * 10
        while (ips.size < count && attempts < maxAttempts) {
            attempts++
            val range = parsedRanges[random.nextInt(parsedRanges.size)]
            val ipLong = range.startLong + (random.nextLong() and Long.MAX_VALUE) % range.count
            ips.add(longToIpv4(ipLong))
        }
        return ips.toList()
    }

    fun getRandomIPv6s(cidrs: List<String>, count: Int = 300): List<String> {
        val ips = mutableSetOf<String>()
        val validCidrs = cidrs.filter { it.contains(":") }
        if (validCidrs.isEmpty()) return emptyList()

        var attempts = 0
        val maxAttempts = count * 10
        while (ips.size < count && attempts < maxAttempts) {
            attempts++
            val cidr = validCidrs[random.nextInt(validCidrs.size)]
            try {
                val parts = cidr.split("/")
                val baseBytes = InetAddress.getByName(parts[0].trim()).address
                if (baseBytes.size != 16) continue
                val prefixLen = if (parts.size > 1) parts[1].trim().toInt().coerceIn(0, 128) else 128

                val fullBytes = prefixLen / 8
                val remBits = prefixLen % 8
                val addr = baseBytes.copyOf()

                if (remBits > 0 && fullBytes < 16) {
                    val mask = (0xFF shl (8 - remBits)) and 0xFF
                    val rnd = random.nextInt(256)
                    addr[fullBytes] = ((addr[fullBytes].toInt() and mask) or (rnd and mask.inv())).toByte()
                    for (i in (fullBytes + 1) until 16) {
                        addr[i] = random.nextInt(256).toByte()
                    }
                } else {
                    for (i in fullBytes until 16) {
                        addr[i] = random.nextInt(256).toByte()
                    }
                }

                ips.add(InetAddress.getByAddress(addr).hostAddress ?: continue)
            } catch (_: Exception) {
                continue
            }
        }
        return ips.toList()
    }

    data class Ipv4CidrRange(val startLong: Long, val count: Long)

    private fun parseIpv4Cidr(cidr: String): Ipv4CidrRange? {
        return try {
            val parts = cidr.split("/")
            val ipStr = parts[0].trim()
            val mask = if (parts.size > 1) parts[1].toInt() else 32
            val ipLong = ipv4ToLong(ipStr)
            val hostBits = 32 - mask
            val totalHosts = if (hostBits >= 31) 1L else (1L shl hostBits)
            Ipv4CidrRange(ipLong, totalHosts)
        } catch (_: Exception) {
            null
        }
    }

    private fun ipv4ToLong(ip: String): Long {
        val bytes = InetAddress.getByName(ip).address
        var result = 0L
        for (b in bytes) {
            result = (result shl 8) or (b.toInt() and 0xFF).toLong()
        }
        return result
    }

    private fun longToIpv4(ipLong: Long): String {
        return "${(ipLong shr 24) and 0xFF}.${(ipLong shr 16) and 0xFF}.${(ipLong shr 8) and 0xFF}.${ipLong and 0xFF}"
    }
}
