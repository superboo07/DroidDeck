package com.droiddeck.launcher

import android.os.ParcelFileDescriptor
import androidx.test.platform.app.InstrumentationRegistry

/** Runs [script] as adb's shell user, which reaches the phone's storage as another app would. */
internal fun shell(script: String): String {
    val (out, input) = InstrumentationRegistry.getInstrumentation().uiAutomation.executeShellCommandRw("sh")
    ParcelFileDescriptor.AutoCloseOutputStream(input).use { it.write((script + "\n").toByteArray()) }
    return ParcelFileDescriptor.AutoCloseInputStream(out).use { it.readBytes().decodeToString() }.trimEnd('\n')
}
