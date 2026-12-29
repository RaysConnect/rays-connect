package com.rays.connect.vpn

/** Projection of observed service + transport state, never saved desired state. */
internal enum class QuickTileTone { ACTIVE, INACTIVE, UNAVAILABLE }
internal enum class QuickTileAction { START, STOP, NONE }
internal data class QuickTileState(
    val tone: QuickTileTone,
    val label: String,
    val action: QuickTileAction,
) {
    companion object {
        fun from(service: String, transport: String?, mode: String, cleanupPending: Boolean): QuickTileState {
            return when (service) {
                "starting" -> QuickTileState(QuickTileTone.UNAVAILABLE, "Connecting…", QuickTileAction.NONE)
                "stopping" -> QuickTileState(QuickTileTone.UNAVAILABLE, "Disconnecting…", QuickTileAction.NONE)
                "running" -> when (transport) {
                    "ready", "connected", "connected_udp", "connected_direct" -> QuickTileState(
                        QuickTileTone.ACTIVE,
                        if (mode == "socks") "SOCKS connected" else "VPN connected",
                        QuickTileAction.STOP,
                    )
                    "measuring", "checking", "reconnecting" -> QuickTileState(
                        QuickTileTone.INACTIVE, "Reconnecting…", QuickTileAction.STOP,
                    )
                    else -> QuickTileState(QuickTileTone.INACTIVE, "Connection unavailable", QuickTileAction.STOP)
                }
                "failed" -> if (cleanupPending) QuickTileState(QuickTileTone.INACTIVE, "Tap to finish disconnecting", QuickTileAction.STOP)
                    else QuickTileState(QuickTileTone.INACTIVE, "Tap to retry", QuickTileAction.START)
                "stopped" -> QuickTileState(QuickTileTone.INACTIVE, "Disconnected", QuickTileAction.START)
                else -> QuickTileState(QuickTileTone.UNAVAILABLE, "Status unavailable", QuickTileAction.NONE)
            }
        }
    }
}
