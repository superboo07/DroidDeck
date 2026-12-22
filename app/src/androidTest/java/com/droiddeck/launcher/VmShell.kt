package com.droiddeck.launcher

import android.os.ParcelFileDescriptor
import androidx.test.platform.app.InstrumentationRegistry

/** Runs [script] as adb's shell user, which reaches the phone's storage as another app would. */
internal fun shell(script: String): String {
    val instrumentation = InstrumentationRegistry.getInstrumentation()
    if (android.os.Build.VERSION.SDK_INT < 29) {
        // it takes a command without quoting, and gives it no input
        val file = java.io.File.createTempFile("vmtest", ".sh", instrumentation.targetContext.getExternalFilesDir(null))
        try {
            file.writeText(script + "\n")
            val out = instrumentation.uiAutomation.executeShellCommand("sh ${file.path}")
            return ParcelFileDescriptor.AutoCloseInputStream(out).use { it.readBytes().decodeToString() }.trimEnd('\n')
        } finally {
            file.delete()
        }
    }
    val (out, input) = instrumentation.uiAutomation.executeShellCommandRw("sh")
    ParcelFileDescriptor.AutoCloseOutputStream(input).use { it.write((script + "\n").toByteArray()) }
    return ParcelFileDescriptor.AutoCloseInputStream(out).use { it.readBytes().decodeToString() }.trimEnd('\n')
}
