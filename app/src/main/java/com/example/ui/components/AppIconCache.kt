package com.example.ui.components

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.drawable.BitmapDrawable
import android.graphics.drawable.Drawable
import android.util.LruCache
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/**
 * Off-main-thread LRU cache for installed app icons.
 * Prevents ApkAssets churn, GC pressure, and UI frame drops during LazyColumn scrolling.
 */
object AppIconCache {
    private const val MAX_CACHED_ICONS = 140
    private val cache = object : LruCache<String, Bitmap>(MAX_CACHED_ICONS) {}

    fun getCached(packageName: String): Bitmap? = cache.get(packageName)

    suspend fun loadIcon(context: Context, packageName: String, sizePx: Int = 84): Bitmap? {
        cache.get(packageName)?.let { return it }
        return withContext(Dispatchers.IO) {
            cache.get(packageName)?.let { return@withContext it }
            val loaded = runCatching {
                val drawable = context.applicationContext.packageManager.getApplicationIcon(packageName)
                drawableToBitmap(drawable, sizePx)
            }.getOrNull()
            if (loaded != null) {
                cache.put(packageName, loaded)
            }
            loaded
        }
    }

    private fun drawableToBitmap(drawable: Drawable, sizePx: Int): Bitmap {
        if (drawable is BitmapDrawable && drawable.bitmap != null) {
            val src = drawable.bitmap
            return if (src.width > sizePx * 2 || src.height > sizePx * 2) {
                Bitmap.createScaledBitmap(src, sizePx, sizePx, true)
            } else {
                src
            }
        }
        val bmp = Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(bmp)
        drawable.setBounds(0, 0, canvas.width, canvas.height)
        drawable.draw(canvas)
        return bmp
    }
}
