package com.rays.connect.vpn

import android.app.Activity
import android.content.Intent
import android.os.Bundle

/** Android dispatches ACTION_QS_TILE_PREFERENCES on long press. Open the
 * launcher UI, not app system settings, and never toggle the connection. */
class TilePreferencesActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        packageManager.getLaunchIntentForPackage(packageName)?.let { launch ->
            launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            startActivity(launch)
        }
        finish()
    }
}
