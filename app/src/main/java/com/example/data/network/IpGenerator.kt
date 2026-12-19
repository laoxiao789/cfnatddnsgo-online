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

    /**
     * Weighted random IPv4 generation:
     * 1) Merge overlapping/duplicate CIDR ranges (crucial for MERGED/BGP modes).
     * 2) Sample strictly proportional to each interval's true IP count so large
     *    official ranges like 172.64.0.0/13 are never drowned out by tiny ranges.
     */
    fun getRandomIPv4s(cidrs: List<String>, count: Int = 500): List<String> {
        val rawRanges = cidrs.mapNotNull { parseIpv4Cidr(it) }
        if (rawRanges.isEmpty()) return emptyList()

        val merged = mergeIpv4Ranges(rawRanges)
        val prefixSums = LongArray(merged.size)
        var totalIps = 0L
        for (i in merged.indices) {
            totalIps += merged[i].count
            prefixSums[i] = totalIps
        }
        if (totalIps <= 0L) return emptyList()

        val target = count.toLong().coerceAtMost(totalIps).toInt()
        val ips = mutableSetOf<String>()
        var attempts = 0
        val maxAttempts = target * 10
        while (ips.size < target && attempts < maxAttempts) {
            attempts++
            val pick = (random.nextLong() and Long.MAX_VALUE) % totalIps
            val idx = findIntervalIndex(prefixSums, pick)
            val range = merged[idx]
            val offset = if (idx == 0) pick else pick - prefixSums[idx - 1]
            ips.add(longToIpv4(range.startLong + offset))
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

    data class Ipv4CidrRange(val startLong: Long, val count: Long) {
        val endLong: Long get() = startLong + count - 1L
    }

    private fun mergeIpv4Ranges(ranges: List<Ipv4CidrRange>): List<Ipv4CidrRange> {
        val sorted = ranges.sortedBy { it.startLong }
        val result = mutableListOf<Ipv4CidrRange>()
        var curStart = sorted[0].startLong
        var curEnd = sorted[0].endLong

        for (i in 1 until sorted.size) {
            val next = sorted[i]
            if (next.startLong <= curEnd + 1L) {
                if (next.endLong > curEnd) curEnd = next.endLong
            } else {
                result.add(Ipv4CidrRange(curStart, curEnd - curStart + 1L))
                curStart = next.startLong
                curEnd = next.endLong
            }
        }
        result.add(Ipv4CidrRange(curStart, curEnd - curStart + 1L))
        return result
    }

    private fun findIntervalIndex(prefixSums: LongArray, target: Long): Int {
        var lo = 0
        var hi = prefixSums.size - 1
        while (lo < hi) {
            val mid = (lo + hi) ushr 1
            if (prefixSums[mid] > target) {
                hi = mid
            } else {
                lo = mid + 1
            }
        }
        return lo
    }

    private fun parseIpv4Cidr(cidr: String): Ipv4CidrRange? {
        return try {
            val parts = cidr.split("/")
            val ipStr = parts[0].trim()
            val mask = if (parts.size > 1) parts[1].trim().toInt().coerceIn(0, 32) else 32
            val ipLong = ipv4ToLong(ipStr)
            val hostBits = 32 - mask
            val totalHosts = if (hostBits >= 31) 1L else (1L shl hostBits)
            val networkStart = if (hostBits >= 32) 0L else (ipLong and (0xFFFFFFFFL shl hostBits and 0xFFFFFFFFL))
            Ipv4CidrRange(networkStart, totalHosts)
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
