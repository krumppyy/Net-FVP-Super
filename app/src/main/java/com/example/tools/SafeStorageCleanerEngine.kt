package com.example.tools

import android.app.ActivityManager
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.net.Uri
import android.os.Debug
import android.os.Environment
import android.os.StatFs
import android.provider.DocumentsContract
import com.example.data.model.CleanerCategory
import com.example.data.model.DeviceHealthSnapshot
import com.example.data.model.RamTelemetry
import com.example.data.model.SafeCleanerFile
import com.example.data.model.StorageOverview
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.security.MessageDigest

/**
 * Play-Policy compliant Intelligent Storage (SSD) & Memory (RAM) Cleaner Engine.
 * Zero Google dependencies & zero broad storage permissions:
 * uses ActivityManager.MemoryInfo, StatFs, and Android Storage Access Framework (DocumentsContract).
 */
object SafeStorageCleanerEngine {

    private const val LARGE_FILE_THRESHOLD_BYTES = 10L * 1024L * 1024L // 10 MB
    private const val SEVEN_DAYS_MS = 7L * 24L * 60L * 60L * 1000L
    private const val MAX_SCAN_FILES = 1200

    fun getStorageOverview(context: Context): StorageOverview {
        val stat = runCatching { StatFs(Environment.getDataDirectory().path) }.getOrNull()
        val total = stat?.totalBytes ?: 0L
        val free = stat?.availableBytes ?: 0L
        val ownCache = measureDirectorySize(context.cacheDir) +
            (context.externalCacheDir?.let { measureDirectorySize(it) } ?: 0L)
        return StorageOverview(
            totalBytes = total,
            freeBytes = free,
            appOwnCacheBytes = ownCache
        )
    }

    fun getRamTelemetry(context: Context): RamTelemetry {
        val am = context.getSystemService(Context.ACTIVITY_SERVICE) as? ActivityManager
        val mi = ActivityManager.MemoryInfo()
        runCatching { am?.getMemoryInfo(mi) }
        val pssBytes = runCatching {
            val dmi = Debug.MemoryInfo()
            Debug.getMemoryInfo(dmi)
            dmi.totalPss.toLong() * 1024L
        }.getOrDefault(0L)
        return RamTelemetry(
            totalRamBytes = mi.totalMem.coerceAtLeast(0L),
            availableRamBytes = mi.availMem.coerceAtLeast(0L),
            lowMemoryThresholdBytes = mi.threshold.coerceAtLeast(0L),
            isLowMemory = mi.lowMemory,
            appPssBytes = pssBytes
        )
    }

    fun buildHealthSnapshot(
        context: Context,
        scannedFiles: List<SafeCleanerFile> = emptyList(),
        autoCompleted: Boolean = false
    ): DeviceHealthSnapshot {
        val storage = getStorageOverview(context)
        val ram = getRamTelemetry(context)
        val safeOld = scannedFiles.filterNot { it.isProtectedRecentOrDoc }
        val dupCount = scannedFiles.count { it.category == CleanerCategory.DUPLICATES }
        return DeviceHealthSnapshot(
            storage = storage,
            ram = ram,
            scannedFileCount = scannedFiles.size,
            safeCleanableCount = safeOld.size,
            safeCleanableBytes = safeOld.sumOf { it.sizeBytes },
            duplicateCount = dupCount,
            lastScannedAtMs = System.currentTimeMillis(),
            isAutoScanCompleted = autoCompleted
        )
    }

    /**
     * Performs safe, Play-compliant 1-Click RAM & Cache Relief:
     * trims own app cache, clears sensitive clipboard, triggers JVM heap GC, and returns freed bytes + refreshed snapshot.
     */
    suspend fun performOneClickSafeRelief(
        context: Context,
        currentScannedFiles: List<SafeCleanerFile> = emptyList()
    ): Pair<Long, DeviceHealthSnapshot> = withContext(Dispatchers.IO) {
        val freedCache = clearOwnAppCache(context)
        clearSensitiveClipboard(context)
        runCatching { System.gc() }
        freedCache to buildHealthSnapshot(context, currentScannedFiles, autoCompleted = true)
    }

    suspend fun clearOwnAppCache(context: Context): Long = withContext(Dispatchers.IO) {
        var freed = 0L
        listOfNotNull(context.cacheDir, context.externalCacheDir).forEach { dir ->
            freed += deleteChildrenSafely(dir)
        }
        freed
    }

    fun clearSensitiveClipboard(context: Context): Boolean = runCatching {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return false
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.P) {
            cm.clearPrimaryClip()
        } else {
            cm.setPrimaryClip(ClipData.newPlainText("", ""))
        }
        true
    }.getOrDefault(false)

    /**
     * Scans all user-granted SAF folder trees recursively into categorized files + SHA-256 duplicates.
     */
    suspend fun scanGrantedTrees(
        context: Context,
        treeUris: Set<String>
    ): List<SafeCleanerFile> = withContext(Dispatchers.IO) {
        if (treeUris.isEmpty()) return@withContext emptyList()
        val resolver = context.contentResolver
        val collected = mutableListOf<SafeCleanerFile>()
        val nowMs = System.currentTimeMillis()

        for (uriStr in treeUris) {
            val treeUri = runCatching { Uri.parse(uriStr) }.getOrNull() ?: continue
            val rootDocId = runCatching { DocumentsContract.getTreeDocumentId(treeUri) }.getOrNull() ?: continue
            val rootLabel = rootDocId.substringAfterLast(':').ifBlank { "Selected Folder" }
            walkTree(
                resolver = resolver,
                treeUri = treeUri,
                parentDocId = rootDocId,
                relativePrefix = rootLabel,
                nowMs = nowMs,
                depth = 0,
                out = collected
            )
            if (collected.size >= MAX_SCAN_FILES) break
        }

        // Compute SHA-256 ONLY for files with matching exact byte sizes (> 4 KB) to detect true duplicates fast
        val sizeGroups = collected
            .filter { it.sizeBytes >= 4096L && it.sizeBytes <= 60L * 1024L * 1024L }
            .groupBy { it.sizeBytes }
            .filter { it.value.size >= 2 }

        val hashByUri = mutableMapOf<String, String>()
        val hashCounts = mutableMapOf<String, Int>()
        for ((_, candidates) in sizeGroups) {
            for (file in candidates) {
                val hash = computeUriSha256(context, Uri.parse(file.uriString)) ?: continue
                hashByUri[file.uriString] = hash
                hashCounts[hash] = (hashCounts[hash] ?: 0) + 1
            }
        }

        collected.map { item ->
            val hash = hashByUri[item.uriString]
            if (hash != null && (hashCounts[hash] ?: 0) >= 2) {
                item.copy(
                    duplicateGroupHash = hash.take(12),
                    category = CleanerCategory.DUPLICATES
                )
            } else {
                item
            }
        }.sortedByDescending { it.sizeBytes }
    }

    suspend fun deleteSelectedFiles(
        context: Context,
        files: List<SafeCleanerFile>
    ): Pair<Int, Long> = withContext(Dispatchers.IO) {
        val resolver = context.contentResolver
        var deletedCount = 0
        var freedBytes = 0L
        for (file in files) {
            val ok = runCatching {
                DocumentsContract.deleteDocument(resolver, Uri.parse(file.uriString))
            }.getOrDefault(false)
            if (ok) {
                deletedCount++
                freedBytes += file.sizeBytes
            }
        }
        deletedCount to freedBytes
    }

    private fun walkTree(
        resolver: android.content.ContentResolver,
        treeUri: Uri,
        parentDocId: String,
        relativePrefix: String,
        nowMs: Long,
        depth: Int,
        out: MutableList<SafeCleanerFile>
    ) {
        if (depth > 6 || out.size >= MAX_SCAN_FILES) return
        val childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, parentDocId)
        val projection = arrayOf(
            DocumentsContract.Document.COLUMN_DOCUMENT_ID,
            DocumentsContract.Document.COLUMN_DISPLAY_NAME,
            DocumentsContract.Document.COLUMN_MIME_TYPE,
            DocumentsContract.Document.COLUMN_SIZE,
            DocumentsContract.Document.COLUMN_LAST_MODIFIED
        )
        runCatching {
            resolver.query(childrenUri, projection, null, null, null)?.use { cursor ->
                val idIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_DOCUMENT_ID)
                val nameIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_DISPLAY_NAME)
                val mimeIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_MIME_TYPE)
                val sizeIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_SIZE)
                val modIdx = cursor.getColumnIndex(DocumentsContract.Document.COLUMN_LAST_MODIFIED)

                while (cursor.moveToNext() && out.size < MAX_SCAN_FILES) {
                    val docId = if (idIdx >= 0) cursor.getString(idIdx).orEmpty() else continue
                    val name = if (nameIdx >= 0) cursor.getString(nameIdx).orEmpty() else continue
                    val mime = if (mimeIdx >= 0) cursor.getString(mimeIdx).orEmpty() else ""
                    val size = if (sizeIdx >= 0) cursor.getLong(sizeIdx).coerceAtLeast(0L) else 0L
                    val lastMod = if (modIdx >= 0) cursor.getLong(modIdx) else 0L

                    // Never touch hidden system marker files (.nomedia) or private databases
                    if (name.startsWith(".") || name.endsWith(".db") || name.endsWith(".crypt14") || name.endsWith(".crypt15")) {
                        continue
                    }

                    val relPath = "$relativePrefix/$name"
                    if (mime == DocumentsContract.Document.MIME_TYPE_DIR) {
                        walkTree(resolver, treeUri, docId, relPath, nowMs, depth + 1, out)
                    } else if (size > 0L) {
                        val docUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, docId)
                        val category = classifyCleanerCategory(relPath, name, size)
                        val isRecent = lastMod > 0L && (nowMs - lastMod) < SEVEN_DAYS_MS
                        val isDoc = isProtectedDocument(name, mime)
                        out.add(
                            SafeCleanerFile(
                                uriString = docUri.toString(),
                                name = name,
                                relativePath = relPath,
                                sizeBytes = size,
                                lastModifiedMs = lastMod,
                                mimeType = mime,
                                category = category,
                                isProtectedRecentOrDoc = isRecent || isDoc
                            )
                        )
                    }
                }
            }
        }
    }

    internal fun classifyCleanerCategory(relativePath: String, fileName: String, sizeBytes: Long): CleanerCategory {
        val lowerPath = relativePath.lowercase()
        val lowerName = fileName.lowercase()
        return when {
            lowerPath.contains("whatsapp") || lowerName.startsWith("img-") && lowerPath.contains("wa") ||
                lowerName.startsWith("ptt-") || lowerName.startsWith("vid-") && lowerPath.contains("wa") ->
                CleanerCategory.WHATSAPP
            lowerPath.contains("telegram") || lowerPath.contains("instagram") ||
                lowerPath.contains("facebook") || lowerPath.contains("snapchat") ||
                lowerPath.contains("tiktok") || lowerPath.contains("twitter") ->
                CleanerCategory.SOCIAL_MEDIA
            sizeBytes >= LARGE_FILE_THRESHOLD_BYTES -> CleanerCategory.LARGE_FILES
            lowerPath.contains("download") || lowerName.endsWith(".apk") ||
                lowerName.endsWith(".tmp") || lowerName.endsWith(".log") || lowerName.endsWith(".zip") ->
                CleanerCategory.DOWNLOADS_TEMP
            else -> CleanerCategory.OTHER
        }
    }

    private fun isProtectedDocument(name: String, mime: String): Boolean {
        val lower = name.lowercase()
        return mime.startsWith("application/pdf") ||
            lower.endsWith(".pdf") || lower.endsWith(".doc") || lower.endsWith(".docx") ||
            lower.endsWith(".xls") || lower.endsWith(".xlsx") || lower.endsWith(".ppt") ||
            lower.endsWith(".txt") || lower.endsWith(".csv") || lower.endsWith(".key")
    }

    private fun computeUriSha256(context: Context, uri: Uri): String? = runCatching {
        val digest = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(16 * 1024)
        context.contentResolver.openInputStream(uri)?.use { input ->
            var read = input.read(buf)
            while (read > 0) {
                digest.update(buf, 0, read)
                read = input.read(buf)
            }
        } ?: return null
        digest.digest().joinToString("") { "%02x".format(it) }
    }.getOrNull()

    private fun measureDirectorySize(dir: File?): Long {
        if (dir == null || !dir.exists()) return 0L
        var total = 0L
        dir.listFiles()?.forEach { child ->
            total += if (child.isDirectory) measureDirectorySize(child) else child.length()
        }
        return total
    }

    private fun deleteChildrenSafely(dir: File): Long {
        var freed = 0L
        dir.listFiles()?.forEach { child ->
            if (child.isDirectory) {
                freed += deleteChildrenSafely(child)
                child.delete()
            } else {
                val len = child.length()
                if (child.delete()) freed += len
            }
        }
        return freed
    }
}
