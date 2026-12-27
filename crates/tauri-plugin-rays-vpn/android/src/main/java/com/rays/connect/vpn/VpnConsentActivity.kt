package com.rays.connect.vpn

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle

/** System consent only; connecting from the shade never needs a Tauri WebView. */
class VpnConsentActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState != null) return
        val permission = VpnService.prepare(this)
        if (permission == null) { ConnectionControl.start(this); finish() }
        else { @Suppress("DEPRECATION") startActivityForResult(permission, 1) }
    }
    @Deprecated("System VPN consent callback")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 1 && resultCode == RESULT_OK) ConnectionControl.start(this)
        finish()
    }
}
