package com.rays.connect.vpn

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.service.quicksettings.TileService
import androidx.core.content.ContextCompat
import org.json.JSONObject
import java.io.File

/** Only non-secret options are cached here. Profile credentials stay in Rust's private store. */
internal object ConnectionControl {
    fun preferences(context: Context) = context.getSharedPreferences("rays-connection", Context.MODE_PRIVATE)
    fun mode(context: Context): String = try {
        val file = File(context.applicationInfo.dataDir, "client-settings/preferences.json")
        if (file.length() > 65536) "vpn" else JSONObject(file.readText()).optString("mode", "vpn")
    } catch (_: Exception) { "vpn" }
    fun refresh(context: Context) {
        TileService.requestListeningState(context, ComponentName(context, RaysTileService::class.java))
    }
    fun call(context: Context, method: String, extras: android.os.Bundle? = null): JSONObject {
        val result = context.contentResolver.call(android.net.Uri.parse("content://${context.packageName}.connection"), method, null, extras)
            ?: throw IllegalStateException("Connection service unavailable")
        return JSONObject(result.getString("status") ?: throw IllegalStateException("Connection status unavailable"))
    }
    fun start(context: Context, dns: String? = null) {
        call(context, "start", android.os.Bundle().apply { if (dns != null) putString("dns", dns) })
    }
    fun startLocal(context: Context, dns: String? = null) {
        val generation = VpnServiceState.begin() ?: return
        val prefs = preferences(context)
        val intent = Intent(context, RaysVpnService::class.java).apply {
            action = RaysVpnService.ACTION_START
            putExtra(RaysVpnService.EXTRA_GENERATION, generation)
            putExtra(RaysVpnService.EXTRA_SOCKS, "127.0.0.1:1080")
            putExtra(RaysVpnService.EXTRA_DNS, dns ?: prefs.getString("dns", "1.1.1.1"))
            putExtra(RaysVpnService.EXTRA_MTU, 1500)
        }
        try { ContextCompat.startForegroundService(context, intent) }
        catch (error: Exception) {
            VpnServiceState.transition(generation, VpnServiceState.FAILED, error.message ?: "Could not start connection")
            VpnServiceState.completeFailedTeardown(generation)
        }
        refresh(context)
    }
    fun stop(context: Context) { call(context, "stop") }
    fun stopLocal(context: Context, generation: Long = VpnServiceState.generation) {
        if (!VpnServiceState.shouldDispatchStop(generation)) return
        context.startService(Intent(context, RaysVpnService::class.java).apply {
            action = RaysVpnService.ACTION_STOP
            putExtra(RaysVpnService.EXTRA_GENERATION, generation)
        })
    }
}
