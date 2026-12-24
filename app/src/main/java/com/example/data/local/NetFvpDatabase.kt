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
        DnsBlocklistEntity::class,
        VaultCredentialEntity::class,
        SecureNoteEntity::class,
        AppPermissionPolicyEntity::class,
        DiscoveredTrackerEntity::class
    ],
    version = 13,
    exportSchema = false
)
abstract class NetFvpDatabase : RoomDatabase() {
    abstract fun appRuleDao(): AppRuleDao
    abstract fun endpointRuleDao(): EndpointRuleDao
    abstract fun connectionLogDao(): ConnectionLogDao
    abstract fun threatEventDao(): ThreatEventDao
    abstract fun dnsBlocklistDao(): DnsBlocklistDao
    abstract fun vaultCredentialDao(): VaultCredentialDao
    abstract fun secureNoteDao(): SecureNoteDao
    abstract fun appPermissionPolicyDao(): AppPermissionPolicyDao
    abstract fun discoveredTrackerDao(): DiscoveredTrackerDao

    companion object {
        @Volatile
        private var INSTANCE: NetFvpDatabase? = null

        private val MIGRATION_2_3 = object : Migration(2, 3) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("CREATE INDEX IF NOT EXISTS `index_connection_logs_destIp` ON `connection_logs` (`destIp`)")
                db.execSQL("CREATE INDEX IF NOT EXISTS `index_connection_logs_decision` ON `connection_logs` (`decision`)")
            }
        }

        private val MIGRATION_3_4 = object : Migration(3, 4) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE app_rules ADD COLUMN lockdownAllowForeground INTEGER NOT NULL DEFAULT 1")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN lockdownAllowBackground INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN allowAdsOverride INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN isAppLocked INTEGER NOT NULL DEFAULT 0")
            }
        }

        val MIGRATION_4_5 = object : Migration(4, 5) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE app_rules ADD COLUMN isLivestreamSafe INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN isPaymentApp INTEGER NOT NULL DEFAULT 0")
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `vault_credentials` (
                        `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                        `serviceName` TEXT NOT NULL,
                        `username` TEXT NOT NULL,
                        `encryptedPassword` TEXT NOT NULL,
                        `websiteOrApp` TEXT NOT NULL,
                        `encryptedNotes` TEXT NOT NULL,
                        `category` TEXT NOT NULL,
                        `strengthScore` INTEGER NOT NULL,
                        `isPinned` INTEGER NOT NULL,
                        `createdAtMs` INTEGER NOT NULL,
                        `updatedAtMs` INTEGER NOT NULL
                    )
                    """.trimIndent()
                )
                db.execSQL("CREATE INDEX IF NOT EXISTS `index_vault_credentials_updatedAtMs` ON `vault_credentials` (`updatedAtMs`)")
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `secure_notes` (
                        `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                        `title` TEXT NOT NULL,
                        `encryptedBody` TEXT NOT NULL,
                        `category` TEXT NOT NULL,
                        `isPinned` INTEGER NOT NULL,
                        `createdAtMs` INTEGER NOT NULL,
                        `updatedAtMs` INTEGER NOT NULL
                    )
                    """.trimIndent()
                )
                db.execSQL("CREATE INDEX IF NOT EXISTS `index_secure_notes_updatedAtMs` ON `secure_notes` (`updatedAtMs`)")
            }
        }

        val MIGRATION_5_6 = object : Migration(5, 6) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `app_permission_policies` (
                        `packageName` TEXT NOT NULL,
                        `permissionName` TEXT NOT NULL,
                        `userAllowed` INTEGER NOT NULL,
                        `enforcedNetworkCut` INTEGER NOT NULL,
                        `updatedAtMs` INTEGER NOT NULL,
                        PRIMARY KEY(`packageName`, `permissionName`)
                    )
                    """.trimIndent()
                )
                db.execSQL("CREATE INDEX IF NOT EXISTS `index_app_permission_policies_packageName` ON `app_permission_policies` (`packageName`)")
            }
        }

        val MIGRATION_6_7 = object : Migration(6, 7) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE app_rules ADD COLUMN lockdownEssentialOnly INTEGER NOT NULL DEFAULT 1")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN streamHoldEnabled INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN blockIpSharing INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN blockLocationSharing INTEGER NOT NULL DEFAULT 0")
                db.execSQL(
                    """
                    CREATE TABLE IF NOT EXISTS `discovered_trackers` (
                        `id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
                        `packageName` TEXT NOT NULL,
                        `appName` TEXT NOT NULL,
                        `hostOrIp` TEXT NOT NULL,
                        `category` TEXT NOT NULL,
                        `modeSeen` TEXT NOT NULL,
                        `reason` TEXT NOT NULL,
                        `hitCount` INTEGER NOT NULL,
                        `firstSeenMs` INTEGER NOT NULL,
                        `lastSeenMs` INTEGER NOT NULL,
                        `status` TEXT NOT NULL
                    )
                    """.trimIndent()
                )
                db.execSQL("CREATE UNIQUE INDEX IF NOT EXISTS `index_discovered_trackers_packageName_hostOrIp_category` ON `discovered_trackers` (`packageName`, `hostOrIp`, `category`)")
                db.execSQL("CREATE INDEX IF NOT EXISTS `index_discovered_trackers_lastSeenMs` ON `discovered_trackers` (`lastSeenMs`)")
                db.execSQL("CREATE INDEX IF NOT EXISTS `index_discovered_trackers_status` ON `discovered_trackers` (`status`)")
            }
        }

        val MIGRATION_7_8 = object : Migration(7, 8) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE app_rules ADD COLUMN blockPushForeground INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN blockPushBackground INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN blockPushInApp INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN blockOverlayTriggers INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN streamMediaOnlyMode INTEGER NOT NULL DEFAULT 0")
            }
        }

        val MIGRATION_8_9 = object : Migration(8, 9) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE app_rules ADD COLUMN blockIncomingData INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN blockOutgoingData INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN noLogPolicy INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN blockLogSharing INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN streamDisablePinLockTrigger INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN streamBlockServerCutSignals INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN streamBlockOverlayEnabled INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE connection_logs ADD COLUMN isOnlineState INTEGER NOT NULL DEFAULT 1")
            }
        }

        val MIGRATION_9_10 = object : Migration(9, 10) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE app_rules ADD COLUMN blockShortConnections INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN blockWriteSettings INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN blockOtherAppAccess INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN blockAdsPerApp INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN blockDirectRawIp INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN blockBlurScreenOverlay INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN blockGooglePlayServices INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN blockOtherVpnAccess INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN blockCleartextHttpPerApp INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN blockQuicPerApp INTEGER NOT NULL DEFAULT 0")
            }
        }

        val MIGRATION_10_11 = object : Migration(10, 11) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE app_rules ADD COLUMN routeThroughVpn INTEGER NOT NULL DEFAULT 1")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN perAppKillSwitch INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN blockTelemetryFingerprinting INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN blockAutoUpdateEndpoints INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN blockWebRtcStunTurn INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN blockSmtpMailRelay INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN blockRemoteDesktopP2p INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN blockCloudStorageExfil INTEGER NOT NULL DEFAULT 0")
            }
        }

        val MIGRATION_11_12 = object : Migration(11, 12) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE app_rules ADD COLUMN antiKickEnabled INTEGER NOT NULL DEFAULT 0")
                db.execSQL("ALTER TABLE app_rules ADD COLUMN antiBlockEnabled INTEGER NOT NULL DEFAULT 0")
            }
        }

        val MIGRATION_12_13 = object : Migration(12, 13) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE app_rules ADD COLUMN followGlobalMode INTEGER NOT NULL DEFAULT 1")
            }
        }

        fun getInstance(context: Context): NetFvpDatabase {
            return INSTANCE ?: synchronized(this) {
                INSTANCE ?: Room.databaseBuilder(
                    context.applicationContext,
                    NetFvpDatabase::class.java,
                    "net_fvp_super.db"
                )
                    .addMigrations(MIGRATION_2_3, MIGRATION_3_4, MIGRATION_4_5, MIGRATION_5_6, MIGRATION_6_7, MIGRATION_7_8, MIGRATION_8_9, MIGRATION_9_10, MIGRATION_10_11, MIGRATION_11_12, MIGRATION_12_13)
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
            DnsBlocklistEntity("data.flurry.com", BlocklistCategory.TRACKERS.name),
            DnsBlocklistEntity("sb.scorecardresearch.com", BlocklistCategory.TRACKERS.name),
            DnsBlocklistEntity("hotjar.com", BlocklistCategory.TRACKERS.name),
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
            // Livestream SDK Telemetry / Analytics / Ad Trackers (keeps media planes alive!)
            DnsBlocklistEntity("statscollector.sd-rtn.com", BlocklistCategory.TELEMETRY.name),
            DnsBlocklistEntity("rtm.statscollector.sd-rtn.com", BlocklistCategory.TELEMETRY.name),
            DnsBlocklistEntity("rtm.logservice.sd-rtn.com", BlocklistCategory.TELEMETRY.name),
            DnsBlocklistEntity("rest-argus-ad.agoralab.co", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("intl-sdklog.trtc.tencent-cloud.com", BlocklistCategory.TELEMETRY.name),
            DnsBlocklistEntity("sdkdc.live.qcloud.com", BlocklistCategory.TELEMETRY.name),
            DnsBlocklistEntity("log.bigo.tv", BlocklistCategory.TELEMETRY.name),
            DnsBlocklistEntity("report.bigo.tv", BlocklistCategory.TELEMETRY.name),
            DnsBlocklistEntity("analytics.bigo.tv", BlocklistCategory.TRACKERS.name),
            DnsBlocklistEntity("ad.bigo.tv", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("data.bigo.sg", BlocklistCategory.TRACKERS.name),
            DnsBlocklistEntity("log-api.zego.im", BlocklistCategory.TELEMETRY.name),
            DnsBlocklistEntity("weblogger.zego.im", BlocklistCategory.TELEMETRY.name),
            // Dedicated AdBlocker Engine Domains (Mobile SDKs, Video Ads, Banners, RTB Exchanges)
            DnsBlocklistEntity("doubleclick.net", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("ad.doubleclick.net", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("googleads.g.doubleclick.net", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("pagead2.googlesyndication.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("tpc.googlesyndication.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("adservice.google.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("googleadservices.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("an.facebook.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("ads.mopub.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("unityads.unity3d.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("ads.inmobi.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("d.applovin.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("ms.applovin.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("rt.applovin.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("supersonicads.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("ironsrc.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("vungle.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("ads.vungle.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("pangolin-sdk-toutiao.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("pangle-global.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("chartboost.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("adcolony.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("tapjoy.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("startappservice.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("amazon-adsystem.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("aax.amazon-adsystem.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("taboola.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("outbrain.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("criteo.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("criteo.net", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("pubmatic.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("rubiconproject.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("openx.net", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("adnxs.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("adsrvr.org", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("casalemedia.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("ads.yahoo.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("ads.youtube.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("ads.tiktok.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("ads.reddit.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("ads.linkedin.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("ads.pinterest.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("ads.twitter.com", BlocklistCategory.ADS.name),
            DnsBlocklistEntity("yandexadexchange.net", BlocklistCategory.ADS.name),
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
