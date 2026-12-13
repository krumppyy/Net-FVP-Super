package com.example.data.local

import android.content.Context
import androidx.room.Database
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase
import com.example.data.model.BlocklistCategory

@Database(
    entities = [
        AppRuleEntity::class,
        EndpointRuleEntity::class,
        ConnectionLogEntity::class,
        ThreatEventEntity::class,
        DnsBlocklistEntity::class
    ],
    version = 3,
    exportSchema = false
)
abstract class NetFvpDatabase : RoomDatabase() {
    abstract fun appRuleDao(): AppRuleDao
    abstract fun endpointRuleDao(): EndpointRuleDao
    abstract fun connectionLogDao(): ConnectionLogDao
    abstract fun threatEventDao(): ThreatEventDao
    abstract fun dnsBlocklistDao(): DnsBlocklistDao

    companion object {
        @Volatile
        private var INSTANCE: NetFvpDatabase? = null

        private val MIGRATION_2_3 = object : Migration(2, 3) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("CREATE INDEX IF NOT EXISTS `index_connection_logs_destIp` ON `connection_logs` (`destIp`)")
                db.execSQL("CREATE INDEX IF NOT EXISTS `index_connection_logs_decision` ON `connection_logs` (`decision`)")
            }
        }

        fun getInstance(context: Context): NetFvpDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: Room.databaseBuilder(
                    context.applicationContext,
                    NetFvpDatabase::class.java,
                    "net_fvp_super.db"
                )
                    .addMigrations(MIGRATION_2_3)
                    .fallbackToDestructiveMigration(dropAllTables = true)
                    .build()
                    .also { INSTANCE = it }
            }
        }

        val defaultSeedBlocklist: List<DnsBlocklistEntity> = listOf(
            // Analytics & Trackers
            DnsBlocklistEntity("analytics.google.com", BlocklistCategory.TRACKERS.name),
            DnsBlocklistEntity("app-measurement.com", BlocklistCategory.TRACKERS.name),
            DnsBlocklistEntity("graph.facebook.com", BlocklistCategory.TRACKERS.name),
            DnsBlocklistEntity("pixel.facebook.com", BlocklistCategory.TRACKERS.name),
            DnsBlocklistEntity("api.mixpanel.com", BlocklistCategory.TRACKERS.name),
            DnsBlocklistEntity("api.amplitude.com", BlocklistCategory.TRACKERS.name),
            DnsBlocklistEntity("in.appcenter.ms", BlocklistCategory.TRACKERS.name),
            DnsBlocklistEntity("api.segment.io", BlocklistCategory.TRACKERS.name),
            DnsBlocklistEntity("events.appsflyer.com", BlocklistCategory.TRACKERS.name),
            DnsBlocklistEntity("app.adjust.com", BlocklistCategory.TRACKERS.name),
            DnsBlocklistEntity("api2.branch.io", BlocklistCategory.TRACKERS.name),
            DnsBlocklistEntity("tr.snapchat.com", BlocklistCategory.TRACKERS.name),
            DnsBlocklistEntity("log-va.tiktokv.com", BlocklistCategory.TRACKERS.name),
            DnsBlocklistEntity("firebaselogging-pa.googleapis.com", BlocklistCategory.TRACKERS.name),
            DnsBlocklistEntity("firebaselogging.googleapis.com", BlocklistCategory.TRACKERS.name),
            DnsBlocklistEntity("firebaseinstallations.googleapis.com", BlocklistCategory.TRACKERS.name),
            DnsBlocklistEntity("crashlyticsreports-pa.googleapis.com", BlocklistCategory.TRACKERS.name),
            DnsBlocklistEntity("stats.g.doubleclick.net", BlocklistCategory.TRACKERS.name),
            // Device & Google / OEM System Telemetry (preserves core FCM push on mtalk.google.com)
            DnsBlocklistEntity("metrics.icloud.com", BlocklistCategory.TELEMETRY.name),
            DnsBlocklistEntity("vortex.data.microsoft.com", BlocklistCategory.TELEMETRY.name),
            DnsBlocklistEntity("mobile.events.data.microsoft.com", BlocklistCategory.TELEMETRY.name),
            DnsBlocklistEntity("telemetry.xiaomi.com", BlocklistCategory.TELEMETRY.name),
            DnsBlocklistEntity("tracking.miui.com", BlocklistCategory.TELEMETRY.name),
            DnsBlocklistEntity("samsungcloudsolution.com", BlocklistCategory.TELEMETRY.name),
            DnsBlocklistEntity("diagmon-sa.samsungdm.com", BlocklistCategory.TELEMETRY.name),
            DnsBlocklistEntity("diagmon.samsungdm.com", BlocklistCategory.TELEMETRY.name),
            DnsBlocklistEntity("metrics.oneplus.cn", BlocklistCategory.TELEMETRY.name),
            DnsBlocklistEntity("clientmetrics-pa.googleapis.com", BlocklistCategory.TELEMETRY.name),
            DnsBlocklistEntity("optimizationguide-pa.googleapis.com", BlocklistCategory.TELEMETRY.name),
            DnsBlocklistEntity("play-fe.googleapis.com", BlocklistCategory.TELEMETRY.name),
            DnsBlocklistEntity("play.googleapis.com", BlocklistCategory.TELEMETRY.name),
            // Ad Networks
            DnsBlocklistEntity("doubleclick.net", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("pagead2.googlesyndication.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("adservice.google.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("ads.mopub.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("unityads.unity3d.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("ads.inmobi.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("d.applovin.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("ad.doubleclick.net", BlocklistCategory.ADS.name),
            // Malware & Phishing
            DnsBlocklistEntity("malware-sinkhole.invalid", BlocklistCategory.MALWARE.name),
            DnsBlocklistEntity("phish-drop.test", BlocklistCategory.MALWARE.name),
            DnsBlocklistEntity("c2-botnet-check.invalid", BlocklistCategory.MALWARE.name),
            DnsBlocklistEntity("exploit-kit-drop.invalid", BlocklistCategory.MALWARE.name),
            // Crypto-Miners
            DnsBlocklistEntity("coinhive.com", BlocklistCategory.CRYPTO_MINERS.name),
            DnsBlocklistEntity("coin-hive.com", BlocklistCategory.CRYPTO_MINERS.name),
            DnsBlocklistEntity("cryptoloot.pro", BlocklistCategory.CRYPTO_MINERS.name),
            DnsBlocklistEntity("minero.cc", BlocklistCategory.CRYPTO_MINERS.name),
            DnsBlocklistEntity("webminepool.com", BlocklistCategory.CRYPTO_MINERS.name)
        )
    }
}
