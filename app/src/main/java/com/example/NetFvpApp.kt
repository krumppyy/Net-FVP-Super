package com.example

import android.app.Application
import com.example.data.local.NetFvpDatabase
import com.example.data.local.PreferencesRepository
import com.example.data.repository.FirewallRepository
import com.example.vpn.FirewallRuntimeHub

class NetFvpApp : Application() {
    lateinit var database: NetFvpDatabase
        private set
    lateinit var preferencesRepository: PreferencesRepository
        private set
    lateinit var firewallRepository: FirewallRepository
        private set

    override fun onCreate() {
        super.onCreate()
        database = NetFvpDatabase.getInstance(this)
        preferencesRepository = PreferencesRepository(this)
        firewallRepository = FirewallRepository(this, database, preferencesRepository)
        FirewallRuntimeHub.attachContext(this)
    }
}
