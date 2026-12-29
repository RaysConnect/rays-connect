package com.rays.connect.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class QuickTileStateTest {
    @Before fun reset() = VpnServiceState.resetForTest()

    @Test fun onlyConfirmedLiveTransportLightsTile() {
        for (transport in listOf("ready", "connected", "connected_udp", "connected_direct")) {
            val state = QuickTileState.from("running", transport, "vpn", false)
            assertEquals(QuickTileTone.ACTIVE, state.tone)
            assertEquals(QuickTileAction.STOP, state.action)
        }
        for (transport in listOf("measuring", "checking", "reconnecting", "disconnected", null, "unknown")) {
            val state = QuickTileState.from("running", transport, "vpn", false)
            assertFalse(state.tone == QuickTileTone.ACTIVE)
            assertEquals(QuickTileAction.STOP, state.action)
        }
    }

    @Test fun stoppingAndStartingNeverDuplicateCommands() {
        for (service in listOf("starting", "stopping")) {
            val state = QuickTileState.from(service, "connected", "vpn", false)
            assertEquals(QuickTileTone.UNAVAILABLE, state.tone)
            assertEquals(QuickTileAction.NONE, state.action)
        }
    }

    @Test fun aFailedCleanupCanStopButCannotStart() {
        assertEquals(QuickTileAction.STOP, QuickTileState.from("failed", null, "vpn", true).action)
        assertEquals(QuickTileAction.START, QuickTileState.from("failed", null, "vpn", false).action)
        assertEquals(QuickTileAction.START, QuickTileState.from("stopped", null, "vpn", false).action)
        assertEquals(QuickTileAction.NONE, QuickTileState.from("unknown", null, "vpn", false).action)
    }

    @Test fun activeModeBelongsToGenerationRatherThanPreferences() {
        val first = VpnServiceState.begin("socks")!!
        assertTrue(VpnServiceState.transition(first, "running"))
        assertEquals("SOCKS connected", QuickTileState.from("running", "ready", VpnServiceState.tileSnapshot().mode, false).label)
        assertTrue(VpnServiceState.transition(first, "stopped"))
        val second = VpnServiceState.begin("vpn")!!
        VpnServiceState.setActiveMode(first, "socks")
        assertEquals(second, VpnServiceState.tileSnapshot().generation)
        assertEquals("vpn", VpnServiceState.tileSnapshot().mode)
        assertEquals("VPN connected", QuickTileState.from("running", "ready", VpnServiceState.tileSnapshot().mode, false).label)
    }
}
