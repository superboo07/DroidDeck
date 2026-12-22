package com.droiddeck.launcher.session

import android.content.Context

/**
 * Programs that cannot use the chosen phone folders: the hook is not in them (static programs, 32-bit ARM
 * ones), so they see the folders' names but cannot open or save files there. The user is told about each once.
 */
internal object PhoneFolderLimits {
    private const val PREFS = "phone-folder-limits"
    private const val TOLD = "told"

    fun started(context: Context, program: String) = synchronized(this) {
        if (SessionPrefs.storageAccess(context) != SessionPrefs.STORAGE_FOLDERS) return@synchronized
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val told = prefs.getStringSet(TOLD, null).orEmpty()
        if (program in told) return@synchronized
        prefs.edit().putStringSet(TOLD, told + program).apply()
        PhoneFolderNotice.limited(context, program)
    }
}
