package com.rays.connect.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnServiceStateTest {
    @Test
    fun staleNotificationCannotStopAReconnectedSession() {
        val old = VpnServiceState.begin()!!
        assertTrue(VpnServiceState.transition(old, VpnServiceState.STOPPED))
        val current = VpnServiceState.begin()!!
        assertTrue(VpnServiceState.transition(current, VpnServiceState.RUNNING))
        assertFalse(VpnServiceState.shouldDispatchStop(old))
        assertFalse(VpnServiceState.transition(old, VpnServiceState.STOPPING))
        assertTrue(VpnServiceState.shouldDispatchStop(current))
        assertEquals(VpnServiceState.RUNNING, VpnServiceState.snapshot().first)
    }

    @org.junit.Before
    fun resetState() {
        VpnServiceState.resetForTest()
    }

    @Test
    fun generationsRejectDuplicateStartAndCannotReturnFromStoppingToRunning() {
        val generation = VpnServiceState.begin()
        assertNotNull(generation)
        assertNull(VpnServiceState.begin())
        assertEquals(true, VpnServiceState.transition(generation!!, VpnServiceState.RUNNING))
        assertNull(VpnServiceState.begin())
        assertEquals(true, VpnServiceState.transition(generation, VpnServiceState.STOPPING))
        assertFalse(VpnServiceState.transition(generation, VpnServiceState.RUNNING))
        assertEquals(true, VpnServiceState.transition(generation, VpnServiceState.STOPPED))

        val next = VpnServiceState.begin()
        assertNotNull(next)
        assertNotEquals(generation, next)
        assertEquals("starting", VpnServiceState.snapshot().first)
    }

    @Test
    fun failedSessionCannotRestartUntilBridgeTeardownCompletes() {
        val generation = VpnServiceState.begin()!!
        assertTrue(VpnServiceState.transition(generation, VpnServiceState.RUNNING))
        assertTrue(VpnServiceState.transition(generation, VpnServiceState.FAILED, "monitor failed"))

        // A restart queued while the service worker is still stopping the old
        // bridge must be rejected instead of replacing its generation.
        assertNull(VpnServiceState.begin())
        assertFalse(VpnServiceState.transition(generation - 1, VpnServiceState.STOPPED))
        assertEquals(VpnServiceState.FAILED, VpnServiceState.snapshot().first)

        assertTrue(VpnServiceState.completeFailedTeardown(generation))
        val next = VpnServiceState.begin()
        assertNotNull(next)
        assertNotEquals(generation, next)
        assertFalse(VpnServiceState.completeFailedTeardown(generation))
    }

    @Test
    fun ordinaryStopCompletesTeardownAndAllowsNextGeneration() {
        val generation = VpnServiceState.begin()!!
        assertTrue(VpnServiceState.transition(generation, VpnServiceState.STOPPING))
        assertFalse(VpnServiceState.shouldDispatchStop(generation))
        assertTrue(VpnServiceState.transition(generation, VpnServiceState.STOPPED))
        assertFalse(VpnServiceState.shouldDispatchStop(generation))
        assertNotNull(VpnServiceState.begin())
    }

    @Test
    fun failedCleanupRemainsVisibleAndStopCanBeRetried() {
        val generation = VpnServiceState.begin()!!
        assertTrue(VpnServiceState.transition(generation, VpnServiceState.FAILED, "cleanup failed"))
        assertTrue(VpnServiceState.cleanupPending())
        assertTrue(VpnServiceState.shouldDispatchStop(generation))
        assertTrue(VpnServiceState.transition(generation, VpnServiceState.STOPPING))
        assertTrue(VpnServiceState.cleanupPending())
        assertFalse(VpnServiceState.shouldDispatchStop(generation))
    }
}
