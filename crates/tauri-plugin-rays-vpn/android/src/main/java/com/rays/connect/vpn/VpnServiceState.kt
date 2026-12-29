package com.rays.connect.vpn

import java.util.concurrent.atomic.AtomicLong

internal object VpnServiceState {
    const val STOPPED = "stopped"
    const val STARTING = "starting"
    const val RUNNING = "running"
    const val STOPPING = "stopping"
    const val FAILED = "failed"

    private val nextGeneration = AtomicLong(1)
    @Volatile var generation: Long = 0
        private set
    @Volatile var state: String = STOPPED
        private set
    @Volatile var error: String? = null
        private set
    private var teardownComplete = true
    private var activeMode = "vpn"

    @Synchronized fun begin(mode: String = "vpn"): Long? {
        if (state == STARTING || state == RUNNING || state == STOPPING) return null
        if (state == FAILED && !teardownComplete) return null
        generation = nextGeneration.getAndIncrement()
        state = STARTING
        activeMode = mode
        error = null
        teardownComplete = false
        return generation
    }

    @Synchronized fun transition(expected: Long, next: String, failure: String? = null): Boolean {
        if (generation != expected) return false
        if (state == STOPPING && next != STOPPED && next != FAILED) return false
        state = next
        error = failure
        if (next == FAILED) teardownComplete = false
        if (next == STOPPED) teardownComplete = true
        return true
    }

    @Synchronized fun setActiveMode(expected: Long, mode: String) {
        if (generation == expected) activeMode = mode
    }

    internal data class TileSnapshot(val generation: Long, val state: String, val mode: String, val cleanupPending: Boolean)

    @Synchronized fun tileSnapshot() = TileSnapshot(generation, state, activeMode, cleanupPending())

    @Synchronized fun completeFailedTeardown(expected: Long): Boolean {
        if (generation != expected || state != FAILED) return false
        teardownComplete = true
        return true
    }

    @Synchronized fun cleanupPending(): Boolean =
        state == STOPPING || (state == FAILED && !teardownComplete)

    @Synchronized fun shouldDispatchStop(expected: Long): Boolean {
        if (generation != expected) return false
        return when (state) {
            STOPPED, STOPPING -> false
            FAILED -> !teardownComplete
            else -> true
        }
    }

    @Synchronized fun resetForTest() {
        generation = 0
        state = STOPPED
        error = null
        teardownComplete = true
        activeMode = "vpn"
    }

    @Synchronized fun snapshot(): Pair<String, String?> = state to error
}
