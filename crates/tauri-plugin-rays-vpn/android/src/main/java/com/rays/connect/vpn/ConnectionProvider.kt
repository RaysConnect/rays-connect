package com.rays.connect.vpn

import android.content.ContentProvider
import android.content.ContentValues
import android.database.Cursor
import android.net.Uri
import android.os.Bundle
import org.json.JSONObject

/** Private same-UID IPC; UI destruction must never own or destroy the transport. */
class ConnectionProvider : ContentProvider() {
    override fun onCreate() = true
    override fun call(method: String, arg: String?, extras: Bundle?): Bundle {
        val context = requireNotNull(context)
        when (method) {
            "start" -> ConnectionControl.startLocal(context, extras?.getString("dns"))
            "stop" -> ConnectionControl.stopLocal(context, extras?.getLong("generation") ?: VpnServiceState.generation)
            "status" -> Unit
            else -> throw IllegalArgumentException("Unknown connection command")
        }
        val (state, error) = VpnServiceState.snapshot()
        val status = JSONObject().apply {
            put("state", state)
            put("generation", VpnServiceState.generation)
            put("error", error ?: JSONObject.NULL)
            put("cleanupPending", VpnServiceState.cleanupPending())
            put("proxy", if (state == VpnServiceState.STOPPED) JSONObject().put("state", "disconnected") else
                try { JSONObject(NativeBridge.clientStatus()) } catch (_: Throwable) { JSONObject().put("state", "disconnected") })
        }
        return Bundle().apply { putString("status", status.toString()) }
    }
    override fun query(uri: Uri, projection: Array<out String>?, selection: String?, args: Array<out String>?, order: String?): Cursor? = null
    override fun getType(uri: Uri): String? = null
    override fun insert(uri: Uri, values: ContentValues?): Uri? = throw UnsupportedOperationException()
    override fun delete(uri: Uri, selection: String?, args: Array<out String>?): Int = throw UnsupportedOperationException()
    override fun update(uri: Uri, values: ContentValues?, selection: String?, args: Array<out String>?): Int = throw UnsupportedOperationException()
}
