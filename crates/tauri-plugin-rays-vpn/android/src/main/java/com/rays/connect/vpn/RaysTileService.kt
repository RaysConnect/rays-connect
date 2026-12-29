package com.rays.connect.vpn

import android.app.PendingIntent
import android.content.Intent
import android.graphics.drawable.Icon
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import org.json.JSONObject
import java.lang.ref.WeakReference

/** In non-active mode Android binds the tile each time the shade is visible.
 * Refresh only while visible, including if Android has restarted :connection. */
class RaysTileService : TileService() {
    private val handler = Handler(Looper.getMainLooper())
    private var listening = false
    private var previous: QuickTileState? = null
    private val refreshTick = object : Runnable {
        override fun run() {
            if (!listening) return
            render()
            handler.postDelayed(this, 750)
        }
    }

    override fun onTileAdded() {
        super.onTileAdded()
        render(force = true)
    }

    override fun onStartListening() {
        super.onStartListening()
        listening = true
        visibleTile = WeakReference(this)
        handler.removeCallbacks(refreshTick)
        previous = null
        refreshTick.run()
    }

    override fun onStopListening() {
        stopRefresh()
        super.onStopListening()
    }

    override fun onDestroy() {
        stopRefresh()
        super.onDestroy()
    }

    private fun stopRefresh() {
        listening = false
        handler.removeCallbacks(refreshTick)
        if (visibleTile?.get() === this) visibleTile = null
    }

    /** Tile, provider and foreground service share the :connection process. */
    private fun observedState(): Pair<VpnServiceState.TileSnapshot, QuickTileState> {
        val snapshot = VpnServiceState.tileSnapshot()
        val proxy = if (snapshot.state == VpnServiceState.RUNNING) {
            try { JSONObject(NativeBridge.clientStatus()).optString("state") }
            catch (_: Throwable) { null }
        } else null
        // The native read is lock-free with a measuring fallback. If service
        // generation/state changed during that read, don't display old data.
        val current = VpnServiceState.tileSnapshot()
        val transport = proxy.takeIf { current == snapshot }
        return current to QuickTileState.from(current.state, transport, current.mode, current.cleanupPending)
    }

    private fun render(force: Boolean = false) {
        val state = observedState().second
        if (!force && previous == state) return
        qsTile?.apply {
            label = "Rays Connect"
            icon = Icon.createWithResource(this@RaysTileService, R.drawable.rays_notification)
            this.state = when (state.tone) {
                QuickTileTone.ACTIVE -> Tile.STATE_ACTIVE
                QuickTileTone.INACTIVE -> Tile.STATE_INACTIVE
                QuickTileTone.UNAVAILABLE -> Tile.STATE_UNAVAILABLE
            }
            if (Build.VERSION.SDK_INT >= 29) subtitle = state.label
            contentDescription = "Rays Connect, ${state.label}"
            if (Build.VERSION.SDK_INT >= 30) stateDescription = state.label
            updateTile()
            previous = state
        }
    }

    override fun onClick() {
        super.onClick()
        unlockAndRun {
            val (snapshot, state) = observedState()
            try {
                when (state.action) {
                    QuickTileAction.STOP -> ConnectionControl.stopLocal(this, snapshot.generation)
                    QuickTileAction.NONE -> Unit
                    QuickTileAction.START -> {
                        if (ConnectionControl.mode(this) == "vpn" && VpnService.prepare(this) != null) {
                            val intent = Intent(this, VpnConsentActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            if (Build.VERSION.SDK_INT >= 34) {
                                startActivityAndCollapse(PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE))
                            } else {
                                @Suppress("DEPRECATION")
                                startActivityAndCollapse(intent)
                            }
                        } else ConnectionControl.startLocal(this)
                    }
                }
            } catch (_: Exception) {
                // Android may decline service launch during a background
                // transition. The next observed state remains authoritative.
            }
            render(force = true)
        }
    }

    companion object {
        @Volatile private var visibleTile: WeakReference<RaysTileService>? = null
        internal fun refreshIfListening() {
            visibleTile?.get()?.let { tile -> tile.handler.post { if (tile.listening) tile.render() } }
        }
    }
}
