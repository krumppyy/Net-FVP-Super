package com.example.vpn

import java.util.LinkedHashMap

/**
 * Thread-safe bounded 5-tuple LRU cache with TTL for ConnectivityManager.getConnectionOwnerUid()
 * lookups so hot packet flows do not trigger a binder call and InetAddress lookup on every packet.
 */
class FlowUidCache(
    private val maxEntries: Int = 4096,
    private val ttlMs: Long = 60_000L,
    private val clockMs: () -> Long = { System.currentTimeMillis() }
) {
    data class FlowKey(
        val protocol: Int,
        val srcIp: String,
        val srcPort: Int,
        val dstIp: String,
        val dstPort: Int
    )

    private data class Entry(
        val uid: Int,
        val expiresAtMs: Long
    )

    private val map = object : LinkedHashMap<FlowKey, Entry>(
        minOf(maxEntries, 256),
        0.75f,
        true
    ) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<FlowKey, Entry>?): Boolean {
            return size > maxEntries
        }
    }

    @Synchronized
    fun get(key: FlowKey): Int? {
        val entry = map[key] ?: return null
        if (clockMs() >= entry.expiresAtMs) {
            map.remove(key)
            return null
        }
        return entry.uid
    }

    @Synchronized
    fun put(key: FlowKey, uid: Int) {
        if (maxEntries <= 0) return
        map[key] = Entry(uid = uid, expiresAtMs = clockMs() + ttlMs)
    }

    @Synchronized
    fun clear() {
        map.clear()
    }

    @Synchronized
    fun size(): Int = map.size
}
