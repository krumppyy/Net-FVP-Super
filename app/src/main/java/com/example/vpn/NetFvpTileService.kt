package com.example.vpn

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import com.example.MainActivity

class NetFvpTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        refreshTileState()
    }

    override fun onClick() {
        super.onClick()
        val app = applicationContext as? com.example.NetFvpApp
        val humanLocked = app?.let {
            FirewallRuntimeHub.lastKnownHumanOnlyVpnLock.value
        } ?: true
        if (humanLocked) {
            val intent = Intent(this, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val pi = android.app.PendingIntent.getActivity(
                    this,
                    0,
                    intent,
                    android.app.PendingIntent.FLAG_IMMUTABLE
                )
                startActivityAndCollapse(pi)
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(intent)
            }
            refreshTileState()
            return
        }
        val targetRunning: Boolean? = if (FirewallRuntimeHub.isVpnRunning.value) {
            if (FirewallRuntimeHub.stopVpnService(this)) false else null
        } else {
            if (VpnService.prepare(this) == null) {
                if (FirewallRuntimeHub.startVpnService(this, humanInitiated = true)) true else null
            } else {
                val intent = Intent(this, MainActivity::class.java).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    val pi = android.app.PendingIntent.getActivity(
                        this,
                        0,
                        intent,
                        android.app.PendingIntent.FLAG_IMMUTABLE
                    )
                    startActivityAndCollapse(pi)
                } else {
                    @Suppress("DEPRECATION")
                    startActivityAndCollapse(intent)
                }
                null
            }
        }
        refreshTileState(overrideRunning = targetRunning)
    }

    private fun refreshTileState(overrideRunning: Boolean? = null) {
        val tile = qsTile ?: return
        val running = overrideRunning ?: FirewallRuntimeHub.isVpnRunning.value
        tile.state = if (running) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = if (running) "Net FVP ON" else "Net FVP OFF"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = if (running) FirewallRuntimeHub.activeNetwork.value.badgeLabel else "Tap to arm"
        }
        tile.updateTile()
    }

    companion object {
        fun requestTileSync(context: Context) {
            runCatching {
                requestListeningState(
                    context,
                    ComponentName(context, NetFvpTileService::class.java)
                )
            }
        }
    }
}
