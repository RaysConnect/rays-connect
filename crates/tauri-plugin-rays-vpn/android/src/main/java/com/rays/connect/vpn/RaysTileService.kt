package com.rays.connect.vpn

import android.app.PendingIntent
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService

class RaysTileService : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        val state = VpnServiceState.snapshot().first
        qsTile?.apply {
            label = "Rays Connect"
            icon = Icon.createWithResource(this@RaysTileService, R.drawable.rays_notification)
            this.state = when (state) {
                VpnServiceState.RUNNING -> Tile.STATE_ACTIVE
                VpnServiceState.STARTING, VpnServiceState.STOPPING -> Tile.STATE_UNAVAILABLE
                else -> Tile.STATE_INACTIVE
            }
            if (Build.VERSION.SDK_INT >= 29) subtitle = when (state) {
                VpnServiceState.RUNNING -> if (ConnectionControl.mode(this@RaysTileService) == "socks") "SOCKS connected" else "VPN connected"
                VpnServiceState.STARTING -> "Connecting…"
                VpnServiceState.STOPPING -> "Disconnecting…"
                VpnServiceState.FAILED -> "Tap to retry"
                else -> "Disconnected"
            }
            updateTile()
        }
    }
    override fun onClick() {
        super.onClick()
        unlockAndRun {
            when (VpnServiceState.snapshot().first) {
                VpnServiceState.RUNNING -> ConnectionControl.stop(this)
                VpnServiceState.STARTING, VpnServiceState.STOPPING -> Unit
                else -> {
                    if (ConnectionControl.mode(this) == "vpn" && VpnService.prepare(this) != null) {
                        val intent = Intent(this, VpnConsentActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        if (Build.VERSION.SDK_INT >= 34) {
                            startActivityAndCollapse(PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE))
                        } else {
                            @Suppress("DEPRECATION")
                            startActivityAndCollapse(intent)
                        }
                    } else ConnectionControl.start(this)
                }
            }
            onStartListening()
        }
    }
}
