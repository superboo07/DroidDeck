package com.droiddeck.launcher.runtime

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.File
import java.util.UUID
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class AppImageManagerVmTest {
    private val dir = File(InstrumentationRegistry.getInstrumentation().targetContext.filesDir, "appimage-test").apply { deleteRecursively(); mkdirs() }

    @After fun tearDown() { dir.deleteRecursively() }

    /** The file's state as droiddeck-appimage-run takes it, with a time to the nanosecond. */
    private fun guestStat(file: File): String {
        // Android's own stat gives no nanoseconds before
        org.junit.Assume.assumeTrue(android.os.Build.VERSION.SDK_INT >= 29)
        val process = ProcessBuilder("/system/bin/stat", "-Lc", "%s %y %i", file.path).apply { environment()["TZ"] = "UTC0" }.redirectErrorStream(true).start()
        return process.inputStream.bufferedReader().readText().trim().also { assertEquals(it, 0, process.waitFor()) }
    }

    @Test fun theGuestsImageStateIsRecognized() {
        repeat(20) {
            val file = File(dir, "image$it").apply { writeBytes(ByteArray(100 + it)) }
            assertEquals(guestStat(file), AppImageManager.guestState(file))
        }
    }

    @Test fun anUpdateTheAppMadeIsAdopted() {
        val instance = UUID.randomUUID().toString()
        File(dir, ".instance").writeText(instance)
        val work = File(dir, ".import-1")
        File(work, "app").mkdirs()
        File(work, AppImageManager.IMAGE).writeText("one")
        File(work, "app/.droiddeck-image").writeText(guestStat(File(work, AppImageManager.IMAGE)))
        assertTrue(AppImageManager.putInPlace(work, dir))
        assertNull(AppImageManager.replacedImage(dir))
        val image = File(dir, AppImageManager.IMAGE)
        Thread.sleep(20)
        File(dir, "download").apply { writeText("version two") }.renameTo(image)
        assertEquals(image, AppImageManager.replacedImage(dir))
        // not before the guest unpacked it
        assertFalse(AppImageManager.adoptImage(dir, instance, mapOf("version" to "2")) { true })
        File(dir, "app/.droiddeck-image").writeText(guestStat(image) + "\n")
        assertFalse(AppImageManager.adoptImage(dir, "another", mapOf("version" to "2")) { true })
        assertTrue(AppImageManager.adoptImage(dir, instance, mapOf("version" to "2")) { it.readBytes().decodeToString() == "version two" })
        assertEquals("2", File(dir, "version").readText().trim())
        assertNull(AppImageManager.replacedImage(dir))
    }

    /** Another program that holds the flock of [file], as droiddeck-appimage-run does, until it is closed. */
    private fun program(file: File, how: String): java.io.Closeable? {
        val process = ProcessBuilder("/system/bin/sh", "-c", "exec 8<\"$1\"; flock $how -n 9 9<&8 && echo held && read x", "sh", file.path)
            .redirectErrorStream(true).start()
        val said = process.inputStream.bufferedReader().readLine()
        if (said == "held") return java.io.Closeable { process.outputStream.close(); process.waitFor() }
        assertNull(said)
        return null
    }

    @Test fun theAppAndItsProgramsKeepEachOthersLocks() {
        val lock = File(dir, ".lock")
        FileLock.take(lock)!!.use { assertNull(program(lock, "-x")) }
        program(lock, "-x")!!.use { assertNull(FileLock.take(lock)) }
        val version = File(dir, "app-1").apply { mkdirs() }
        program(version, "-s")!!.use {
            assertNull(FileLock.take(version))
            program(version, "-s")!!.close()
        }
        FileLock.take(version)!!.use { assertNull(program(version, "-s")) }
    }

    @Test fun aRunningAppKeepsItsFilesThroughAnUpdateAndARemoval() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val id = "vm-test"
        val dir = AppImageManager.dir(context, id).apply { deleteRecursively(); mkdirs() }
        fun unpacked(work: File, text: String): File {
            File(work, "app").mkdirs()
            File(work, "app/AppRun").writeText(text)
            File(work, AppImageManager.IMAGE).writeText(text)
            return work
        }
        try {
            File(dir, ".instance").writeText("one")
            File(dir, "name").writeText("Test")
            assertTrue(AppImageManager.putInPlace(unpacked(File(dir, ".import-1"), "old"), dir))
            val first = File(dir, "app").canonicalFile
            program(first, "-s")!!.use {
                assertTrue(AppImageManager.putInPlace(unpacked(File(dir, ".import-2"), "newer"), dir))
                assertTrue(AppImageManager.list(context).any { it.id == id })
                assertEquals("old", File(first, "AppRun").readText())
                assertEquals("newer", File(dir, "app/AppRun").readText())
            }
            AppImageManager.list(context)
            assertFalse(first.exists())
            val second = File(dir, "app").canonicalFile
            program(second, "-s")!!.use {
                assertTrue(AppImageManager.remove(context, id, "one"))
                assertFalse(AppImageManager.list(context).any { it.id == id })
                assertEquals("newer", File(second, "AppRun").readText())
            }
            AppImageManager.list(context)
            assertFalse(dir.exists())
        } finally {
            dir.deleteRecursively()
        }
    }
}
