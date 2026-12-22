package com.droiddeck.launcher.session

import android.content.Context
import android.content.Intent
import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.net.Uri
import android.provider.DocumentsContract
import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContracts
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import com.droiddeck.launcher.files.PhoneFolders
import com.droiddeck.launcher.runtime.LinuxRuntime
import com.droiddeck.launcher.shell
import java.io.File
import java.io.FileDescriptor
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.regex.Pattern
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/** The bridge on a folder picked in Android's own picker, asked over its socket as the hook asks it. */
@RunWith(AndroidJUnit4::class)
class PhoneFolderBridgeVmTest {
    private val context: Context get() = InstrumentationRegistry.getInstrumentation().targetContext
    private val base get() = File(context.filesDir, "phonefolders")
    private val recovery get() = File(LinuxRuntime.rootDir(context), "root/Phone folder recovery")
    private var bridge: PhoneFolderBridge? = null
    private lateinit var tree: File

    @Before fun setUp() {
        shell("mkdir -p $PHONE")
        if (PhoneFolders.paths(context).none { it == PATH }) pick()
        shell("rm -rf $PHONE; mkdir -p $PHONE")
        openAll(base)
        base.deleteRecursively()
        recovery.deleteRecursively()
        File(context.filesDir, "phonefolders.retired").deleteRecursively()
        recovery.parentFile!!.mkdirs()
        File(context.filesDir, "phonefolders.journal").delete()
        start()
    }

    @After fun tearDown() {
        bridge?.close()
        openAll(base)
        base.deleteRecursively()
        recovery.deleteRecursively()
    }

    private fun openAll(dir: File) {
        if (dir.isDirectory) dir.walkTopDown().forEach { if (it.isDirectory) Os.chmod(it.path, 0b111_000_000) }
    }

    private fun pick() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val device = UiDevice.getInstance(instrumentation)
        val activity = instrumentation.startActivitySync(
            Intent(context, ComponentActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) as ComponentActivity
        var picked: Uri? = null
        instrumentation.runOnMainSync {
            activity.activityResultRegistry.register("tree", ActivityResultContracts.OpenDocumentTree()) { picked = it }
                .launch(DocumentsContract.buildDocumentUri("com.android.externalstorage.documents", "primary:$NAME"))
        }
        // Android 10 names the folder on the button, and Android before it asks nothing more
        for (label in listOf("use this folder|allow access to.*|select") + if (android.os.Build.VERSION.SDK_INT >= 29) listOf("allow") else emptyList()) {
            val button = device.wait(Until.findObject(By.text(Pattern.compile(label, Pattern.CASE_INSENSITIVE or Pattern.DOTALL)).enabled(true)), 15_000)
            assertNotNull("no \"$label\" in the picker", button)
            button.click()
        }
        waitFor("the picker's answer") { picked != null }
        assertTrue(PhoneFolders.add(context, picked!!))
        activity.finish()
    }

    private fun start() {
        bridge?.close()
        val folder = PhoneFolders.list(context).single { it.path == PATH }
        val (started, mounts) = PhoneFolderBridge.start(context, listOf(folder)) { true }!!
        bridge = started
        tree = mounts.first().shadow
    }

    private fun ask(vararg fields: String, use: (FileDescriptor) -> Unit = {}): Int = askIn(null, *fields, use = use)

    /** [ask] with the names "@name" in the open folder [folder]. */
    private fun askIn(folder: FileDescriptor?, vararg fields: String, use: (FileDescriptor) -> Unit = {}): Int = LocalSocket().use { s ->
        s.connect(LocalSocketAddress(bridge!!.socketName))
        folder?.let { s.setFileDescriptorsForSend(Array(fields.count { f -> f.startsWith("@") }) { _ -> it }) }
        s.outputStream.write((fields.joinToString("\t") + "\n").toByteArray())
        val answer = StringBuilder()
        while (true) {
            val b = s.inputStream.read()
            if (b < 0 || b == '\n'.code) break
            answer.append(b.toChar())
        }
        s.ancillaryFileDescriptors?.forEach { fd -> try { use(fd) } finally { Os.close(fd) } }
        answer.toString().toInt()
    }

    private fun waitFor(what: String, done: () -> Boolean) {
        val end = System.currentTimeMillis() + 15_000
        while (!done()) {
            assertTrue("$what did not come", System.currentTimeMillis() < end)
            Thread.sleep(50)
        }
    }

    /** Lists the folder until [done]: a listing is not made again for a moment (RELIST_MS). */
    private fun list(done: () -> Boolean) = waitFor("the listing") { assertEquals(0, ask("LIST", tree.path)); done() }

    private val emptyBlocks by lazy { File.createTempFile("empty", null, context.filesDir).let { f -> Os.stat(f.path).st_blocks.also { f.delete() } } }

    private fun shadow(name: String) = File(tree, name)
    private fun inode(name: String) = Os.lstat(shadow(name).path).st_ino
    private fun isPlaceholder(name: String) = Os.lstat(shadow(name).path).let { it.st_mode and 0xfff == 0 && it.st_blocks <= emptyBlocks }
    private fun onPhone() = shell("ls -A $PHONE").lines().filter { it.isNotEmpty() }.toSet()

    /** What a program the hook is not in does at a moment the folder is open. */
    private fun leave(name: String, make: (File) -> Unit) {
        Os.chmod(tree.path, 0b111_000_000)
        shadow(name).delete()
        make(shadow(name))
        Os.chmod(tree.path, 0b1_101_000_000)
    }

    /** phone_shown_ino */
    private fun shown(inode: Long): Long {
        val table = ByteBuffer.wrap(File(base.path + ".ids").readBytes()).order(ByteOrder.LITTLE_ENDIAN)
        var slot = PhoneFolderIds.slotOf(inode)
        while (true) {
            val key = table.getLong(slot * 16)
            if (key == 0L) return inode
            if (key == inode) return table.getLong(slot * 16 + 8)
            slot = (slot + 1) % PhoneFolderIds.SLOTS
        }
    }

    @Test fun aFileIsReadWrittenAndListed() {
        shell("printf hello > $PHONE/a.txt; mkdir $PHONE/sub")
        // it may have been listed before it was written
        list { shadow("a.txt").length() == 5L }
        assertTrue(isPlaceholder("a.txt"))
        var read = ""
        assertEquals(0, ask("OPEN", shadow("a.txt").path, "0") { fd -> read = ByteArray(5).also { Os.read(fd, it, 0, 5) }.decodeToString() })
        assertEquals("hello", read)
        list { shadow("sub").isDirectory }
        assertEquals(0, ask("OPEN", shadow("sub/new.txt").path, "${OsConstants.O_WRONLY or OsConstants.O_CREAT}") { fd ->
            Os.write(fd, "made".toByteArray(), 0, 4)
        })
        assertEquals("made", shell("cat $PHONE/sub/new.txt"))
    }

    @Test fun whatAProgramLeftInAnEarlierSessionIsPutOnThePhone() {
        shell("printf phone > $PHONE/kept.txt")
        list { shadow("kept.txt").exists() }
        bridge!!.close()
        leave("empty.txt") { it.createNewFile() }
        leave("sparse.bin") { f -> java.io.RandomAccessFile(f, "rw").use { it.setLength(100_000) } }
        leave("data.txt") { it.writeText("data") }
        assertEquals(emptyBlocks, Os.lstat(shadow("sparse.bin").path).st_blocks)
        start()
        waitFor("the files on the phone") { onPhone().containsAll(setOf("empty.txt", "sparse.bin", "data.txt", "kept.txt")) }
        waitFor("the sparse file whole") { shell("stat -c %s $PHONE/sparse.bin") == "100000" }
        waitFor("the data") { shell("cat $PHONE/data.txt") == "data" }
        assertEquals("phone", shell("cat $PHONE/kept.txt"))
        assertEquals(4, onPhone().size)
    }

    @Test fun whatAProgramWritesWhileItsFileIsCopiedIsKept() {
        bridge!!.close()
        leave("big.bin") { f -> f.outputStream().use { out -> val mb = ByteArray(1 shl 20) { 7 }; repeat(400) { out.write(mb) } } }
        start()
        // its start has been copied by then
        waitFor("the copy") { shell("du -sk $PHONE").substringBefore('\t').trim().toInt() > 20_000 }
        java.io.RandomAccessFile(shadow("big.bin"), "rw").use { it.write("head".toByteArray()) }
        waitFor("the file on the phone") { "big.bin" in onPhone() && !shadow("big.bin").let { it.exists() && !isPlaceholder(it.name) } }
        assertEquals("head", shell("dd if=$PHONE/big.bin bs=4 count=1 2>/dev/null"))
        assertEquals(setOf("big.bin"), onPhone())
        assertTrue(!recovery.exists())
    }

    @Test fun nothingAProgramWritesToAFileIsLostWhenItIsPutOnThePhone() {
        bridge!!.close()
        val names = (0 until 100).map { "f$it.bin" }
        for (name in names) leave(name) { it.writeText("00000000") }
        start()
        // each is opened, written and closed again and again, about as long after the last time as its copy takes to
        // be given its name, until it can no longer be opened
        val last = java.util.concurrent.ConcurrentHashMap<String, String>()
        val writers = names.mapIndexed { i, name ->
            Thread {
                val random = java.util.Random(i.toLong())
                var n = 0
                while (n < 12) {
                    Thread.sleep(500L + random.nextInt(700))
                    val value = "%08d".format(++n)
                    try {
                        java.io.RandomAccessFile(shadow(name), "rw").use { it.write(value.toByteArray()) }
                    } catch (e: java.io.FileNotFoundException) {
                        break
                    }
                    last[name] = value
                }
            }.apply { start() }
        }
        writers.forEach { it.join() }
        waitFor("the files on the phone") { onPhone() == names.toSet() && names.all { isPlaceholder(it) } }
        for (name in names) assertEquals(name, last[name] ?: "00000000", shell("cat $PHONE/$name"))
        bridge!!.close()
        assertTrue(!recovery.exists())
    }

    @Test fun aFileIsMadeInAFolderThatWasNotListedYet() {
        shell("mkdir -p $PHONE/a/b")
        assertEquals(0, ask("OPEN", shadow("a/b/new.txt").path, "${OsConstants.O_WRONLY or OsConstants.O_CREAT}"))
        assertTrue(isPlaceholder("a/b/new.txt"))
        assertEquals(0, ask("MKDIR", shadow("a/b/made").path))
        assertTrue(shadow("a/b/made").isDirectory)
    }

    @Test fun aNewFileStaysListedWhileTheFolderIsListedAgain() {
        // a folder that takes a while to list, listed again and again as when the phone tells of changes
        shell("cd $PHONE; i=0; while [ \$i -lt 1500 ]; do : > old\$i; i=\$((i+1)); done")
        val root = PhoneFolderBridge::class.java.getDeclaredField("roots").apply { isAccessible = true }.get(bridge).let { (it as Map<*, *>).values.single()!! }
        val again = PhoneFolderBridge::class.java.getDeclaredMethod("list", root.javaClass, String::class.java).apply { isAccessible = true }
        val gone = java.util.Collections.synchronizedSet(HashSet<String>())
        val made = java.util.Collections.synchronizedList(ArrayList<String>())
        val done = java.util.concurrent.atomic.AtomicBoolean()
        val looking = Thread {
            while (!done.get()) for (name in synchronized(made) { made.toList() }) if (!shadow(name).exists()) gone += name
        }.apply { start() }
        val listings = java.util.concurrent.atomic.AtomicInteger()
        val listing = Thread { while (!done.get()) { again.invoke(bridge, root, ""); listings.incrementAndGet() } }.apply { start() }
        (0 until 4).map { t ->
            Thread {
                for (i in 0 until 60) {
                    val name = "n$t-$i.txt"
                    if (ask("OPEN", shadow(name).path, "${OsConstants.O_WRONLY or OsConstants.O_CREAT}") == 0) made += name
                }
            }.apply { start() }
        }.forEach { it.join() }
        Thread.sleep(500)
        done.set(true)
        looking.join()
        listing.join()
        assertTrue("listed ${listings.get()} times", listings.get() >= 3)
        assertEquals(240, made.size)
        assertEquals(emptySet<String>(), gone.toSet())
    }

    @Test fun aFolderIsNotRemovedWithWhatAnotherAppJustPutInIt() {
        for (i in 0 until 150) assertEquals(0, ask("MKDIR", shadow("d$i").path))
        // the other app goes over the folders again and again while they are removed
        val wrote = java.util.Collections.synchronizedSet(HashSet<Int>())
        val others = (0 until 4).map { t ->
            Thread {
                shell("n=0; while [ \$n -lt 3000 ] && [ ! -e $PHONE/stop ]; do i=\$(((n*37+$t*41)%150)); n=\$((n+1)); [ \$((RANDOM%25)) = 0 ] && : 2>/dev/null > $PHONE/d\$i/file && echo \$i; done")
                    .lines().filter { it.isNotEmpty() }.forEach { wrote += it.toInt() }
            }.apply { start() }
        }
        val removed = HashSet<Int>()
        for (i in (0 until 150).shuffled(java.util.Random(1))) when (val e = ask("RMDIR", shadow("d$i").path)) {
            0 -> removed += i
            else -> assertEquals("d$i", OsConstants.ENOTEMPTY, e)
        }
        shell(": > $PHONE/stop")
        others.forEach { it.join() }
        assertTrue("none was written", wrote.isNotEmpty())
        assertEquals("removed with a file in them", emptySet<Int>(), wrote.toSet() intersect removed)
        val there = shell("ls -d $PHONE/d*/file 2>/dev/null").lines().filter { it.isNotEmpty() }.size
        assertEquals("folders that are there, all with their file", 150 - removed.size, there)
        assertTrue(onPhone().none { it.startsWith(".dd-") })
    }

    @Test fun whatProgramsMakeInAFolderIsNotRemovedWithIt() {
        val lost = java.util.Collections.synchronizedList(ArrayList<String>())
        val pool = java.util.concurrent.Executors.newFixedThreadPool(4)
        var kept = 0
        for (i in 0 until 120) {
            assertEquals(0, ask("MKDIR", shadow("d$i").path))
            assertEquals(0, ask("MKDIR", shadow("empty$i").path))
            val together = java.util.concurrent.CyclicBarrier(3)
            val made = pool.submit<Int> { together.await(); Thread.sleep((i % 6).toLong()); ask("OPEN", shadow("d$i/file").path, "${OsConstants.O_WRONLY or OsConstants.O_CREAT}") { Os.write(it, "kept".toByteArray(), 0, 4) } }
            val removed = pool.submit<Int> { together.await(); if (i % 2 == 0) ask("RMDIR", shadow("d$i").path) else ask("RENAME", shadow("empty$i").path, shadow("d$i").path) }
            together.await()
            if (made.get() == 0) {
                kept++
                if (shell("cat $PHONE/d$i/file") != "kept") lost += "d$i, removed: ${removed.get()}"
            }
            removed.get()
        }
        pool.shutdown()
        assertEquals(emptyList<String>(), lost.toList())
        assertTrue("$kept made", kept > 0)
        assertTrue(onPhone().none { it.startsWith(".dd-") })
    }

    @Test fun aFileThatIsReplacedIsThereAllTheWhile() {
        assertEquals(0, ask("OPEN", shadow("config").path, "${OsConstants.O_WRONLY or OsConstants.O_CREAT}"))
        val done = java.util.concurrent.atomic.AtomicBoolean()
        val missing = java.util.concurrent.atomic.AtomicInteger()
        val reader = Thread { while (!done.get()) if (ask("OPEN", shadow("config").path, "0") != 0) missing.incrementAndGet() }.apply { start() }
        repeat(100) {
            assertEquals(0, ask("OPEN", shadow("config.new").path, "${OsConstants.O_WRONLY or OsConstants.O_CREAT}"))
            assertEquals(0, ask("RENAME", shadow("config.new").path, shadow("config").path))
        }
        done.set(true)
        reader.join()
        assertEquals(0, missing.get())
    }

    @Test fun whatAProgramWroteLateIsKeptWhenTheAppWasStopped() {
        bridge!!.close()
        val dir = File(context.filesDir, "phonefolders.retired/one").apply { mkdirs() }
        val same = File(context.filesDir, "phonefolders.retired/two").apply { mkdirs() }
        File(dir, "file").writeText("written late")
        File(dir, "info").writeText("5\t1\t0\t$NAME\tsub/late.txt")
        File(same, "file").writeText("done")
        val times = ParcelFileDescriptor.open(File(same, "file"), ParcelFileDescriptor.MODE_READ_ONLY).use { NativeFiles.times(it.fd)!! }
        File(same, "info").writeText("4\t${times[0]}\t${times[1]}\t$NAME\tdone.txt")
        start()
        assertEquals("written late", File(recovery, "$NAME/sub/late.txt").readText())
        assertEquals(listOf("late.txt"), recovery.walkTopDown().filter { it.isFile }.map { it.name }.toList())
        assertTrue(File(context.filesDir, "phonefolders.retired").list()!!.isEmpty())
    }

    @Test fun aFolderSetAsideToBeRemovedComesBackWhenTheAppWasStopped() {
        bridge!!.close()
        shell("mkdir $PHONE/.dd-rename-x; printf kept > $PHONE/.dd-rename-x/file")
        File(context.filesDir, "phonefolders.journal").writeText(listOf(base.list()!!.single(), "REMOVING", ".dd-rename-x", "", "", "folder", "folder").joinToString("\t") + "\n")
        start()
        assertEquals("kept", shell("cat $PHONE/folder/file"))
        assertEquals(setOf("folder"), onPhone())
        assertEquals("", File(context.filesDir, "phonefolders.journal").readText())
    }

    @Test fun aRescueStoppedAfterItsCopyGotItsNameMakesNoSecond() {
        bridge!!.close()
        shell("printf whole > $PHONE/save.dat")
        leave("save.dat") { it.writeText("whole"); Os.chmod(it.path, 1) }
        start()
        waitFor("the placeholder") { shadow("save.dat").exists() && isPlaceholder("save.dat") }
        assertEquals(setOf("save.dat"), onPhone())
        assertEquals("whole", shell("cat $PHONE/save.dat"))
    }

    @Test fun aFolderAProgramLeftIsPutOnThePhoneOnce() {
        shell("mkdir $PHONE/there; printf phone > $PHONE/there/kept.txt")
        list { shadow("there").isDirectory }
        assertEquals(0, ask("LIST", shadow("there").path))
        waitFor("the folder's listing") { shadow("there/kept.txt").exists() }
        bridge!!.close()
        leave("made") { File(it, "deep").mkdirs(); for (i in 0 until 5) File(it, "f$i").writeText("$i"); File(it, "deep/g").writeText("g") }
        Os.chmod(shadow("there").path, 0b111_000_000)
        shadow("there/new.txt").writeText("new")
        start()
        waitFor("the files on the phone") { shell("cat $PHONE/made/f* $PHONE/made/deep/g $PHONE/there/new.txt") == "01234gnew" }
        waitFor("their placeholders") { shadow("made/f4").exists() && isPlaceholder("made/f4") && isPlaceholder("there/new.txt") }
        assertEquals("kept.txt new.txt", shell("ls $PHONE/there | xargs"))
        assertEquals("deep f0 f1 f2 f3 f4", shell("ls $PHONE/made | xargs"))
        assertEquals(setOf("made", "there"), onPhone())
        assertFalse(recovery.exists())
    }

    @Test fun filesDeletedOnThePhoneAreNotKeptWithWhatAProgramLeftBesideThem() {
        shell("mkdir $PHONE/gone; printf old > $PHONE/gone/old.txt")
        list { shadow("gone").isDirectory }
        assertEquals(0, ask("LIST", shadow("gone").path))
        waitFor("the folder's listing") { shadow("gone/old.txt").exists() }
        bridge!!.close()
        Os.chmod(shadow("gone").path, 0b111_000_000)
        shadow("gone/new.txt").writeText("new")
        shell("rm -r $PHONE/gone")
        start()
        waitFor("the file on the phone") { shell("cat $PHONE/gone/new.txt") == "new" }
        waitFor("the listing") { !shadow("gone/old.txt").exists() && isPlaceholder("gone/new.txt") }
        assertEquals("new.txt", shell("ls $PHONE/gone"))
        assertFalse(recovery.exists())
    }

    @Test fun aRenameReplacesTheFile() {
        shell("printf new > $PHONE/a.txt; printf older > $PHONE/b.txt")
        list { shadow("a.txt").exists() && shadow("b.txt").exists() }
        assertEquals(0, ask("RENAME", shadow("a.txt").path, shadow("b.txt").path))
        assertEquals(setOf("b.txt"), onPhone())
        assertEquals("new", shell("cat $PHONE/b.txt"))
        assertEquals(3L, shadow("b.txt").length())
        assertFalse(shadow("a.txt").exists())
        assertEquals("", File(context.filesDir, "phonefolders.journal").readText())
    }

    @Test fun aNameThatDiffersOnlyInCaseIsTheNewName() {
        shell("printf mine > $PHONE/foo; mkdir $PHONE/dir; printf in > $PHONE/dir/f; printf text > $PHONE/note.txt")
        list { shadow("foo").exists() && shadow("dir").exists() && shadow("note.txt").exists() }
        for ((from, to) in listOf("foo" to "Foo", "dir" to "Dir", "note.txt" to "Note.TXT")) {
            assertEquals("$from to $to", 0, ask("RENAME", shadow(from).path, shadow(to).path))
        }
        assertEquals(setOf("Foo", "Dir", "Note.TXT"), onPhone())
        assertEquals(setOf("Foo", "Dir", "Note.TXT"), tree.list()!!.toSet())
        assertEquals("mine", shell("cat $PHONE/Foo"))
        assertEquals("in", shell("cat $PHONE/Dir/f"))
        assertEquals("", File(context.filesDir, "phonefolders.journal").readText())
    }

    @Test fun whatAnotherAppAddsAndRemovesShowsWhileTheFolderIsOpen() {
        shell("mkdir $PHONE/sub")
        list { shadow("sub").isDirectory }
        assertEquals(0, ask("LIST", shadow("sub").path))
        // nothing asks for the folder again: what comes is what Android told of
        shell("printf new > $PHONE/added.txt; printf new > $PHONE/sub/deeper.txt")
        waitFor("the added file") { shadow("added.txt").exists() }
        waitFor("the added file in a folder") { shadow("sub/deeper.txt").exists() }
        shell("mv $PHONE/added.txt $PHONE/moved.txt; rm $PHONE/sub/deeper.txt")
        waitFor("the renamed file") { shadow("moved.txt").exists() && !shadow("added.txt").exists() }
        waitFor("the removal") { !shadow("sub/deeper.txt").exists() }
    }

    @Test fun aChangeIsMadeInTheFolderThatIsOpenWhateverHasItsName() {
        shell("mkdir $PHONE/a $PHONE/b; printf mine > $PHONE/a/f; printf other > $PHONE/b/f")
        list { shadow("a").exists() && shadow("b").exists() }
        for (d in listOf("a", "b")) assertEquals(0, ask("LIST", shadow(d).path))
        val folder = Os.open(shadow("a").path, OsConstants.O_RDONLY, 0)
        try {
            for ((from, to) in listOf("a" to "c", "b" to "a", "c" to "b")) assertEquals(0, ask("RENAME", shadow(from).path, shadow(to).path))
            assertEquals(0, askIn(folder, "OPEN", "@new", "${OsConstants.O_WRONLY or OsConstants.O_CREAT}") { Os.write(it, "x".toByteArray(), 0, 1) })
            assertEquals(0, askIn(folder, "MKDIR", "@d"))
            assertEquals(0, askIn(folder, "RENAME", "@f", "@g"))
            assertEquals("d g new", shell("ls $PHONE/b").split(Regex("\\s+")).filter { it.isNotEmpty() }.joinToString(" "))
            assertEquals("mine", shell("cat $PHONE/b/g"))
            assertEquals("f", shell("ls $PHONE/a").trim())
            assertEquals("other", shell("cat $PHONE/a/f"))
            assertEquals(0, askIn(folder, "UNLINK", "@g"))
            assertEquals(0, ask("RENAME", shadow("b/new").path, shadow("new").path))
            assertEquals(0, askIn(folder, "RMDIR", "@d"))
            assertEquals(0, ask("RMDIR", shadow("b").path))
            assertEquals(OsConstants.ENOENT, askIn(folder, "MKDIR", "@late"))
        } finally {
            Os.close(folder)
        }
        assertEquals(setOf("a", "new"), onPhone())
    }

    @Test fun aRenameThatMayNotReplaceKeepsBothFiles() {
        shell("printf new > $PHONE/a.txt")
        list { shadow("a.txt").exists() }
        // made by another app, and not in the shadow tree yet
        shell("printf older > $PHONE/b.txt")
        assertEquals(OsConstants.EEXIST, ask("RENAME_NOREPLACE", shadow("a.txt").path, shadow("b.txt").path))
        assertEquals("new", shell("cat $PHONE/a.txt"))
        assertEquals("older", shell("cat $PHONE/b.txt"))
        assertEquals(0, ask("RENAME_NOREPLACE", shadow("a.txt").path, shadow("c.txt").path))
        assertEquals(setOf("b.txt", "c.txt"), onPhone())
    }

    @Test fun aRenameOverWhatCannotBeMovedAwayKeepsItUntilItCan() {
        shell("printf new > $PHONE/a.txt; printf older > $PHONE/b.txt")
        list { shadow("a.txt").exists() && shadow("b.txt").exists() }
        leave("b.txt") { it.writeText("a program's") }
        recovery.writeText("in the way")
        assertEquals(0, ask("RENAME", shadow("a.txt").path, shadow("b.txt").path))
        assertEquals("a program's", shadow("b.txt").readText())
        assertEquals("new", shell("cat $PHONE/b.txt"))
        recovery.delete()
        assertEquals(0, ask("LIST", tree.path))
        waitFor("the document's placeholder, now ${tree.list()!!.map { it to Os.lstat(shadow(it).path) }}") { shadow("b.txt").exists() && isPlaceholder("b.txt") }
        assertEquals(3L, shadow("b.txt").length())
        assertEquals("a program's", recovery.walkTopDown().single { it.isFile }.readText())
    }

    @Test fun aFileKeepsItsNumberWhenItsPlaceholderIsReplaced() {
        shell("i=0; while [ \$i -lt 300 ]; do printf x > $PHONE/f\$i; i=\$((i+1)); done")
        list { tree.list()!!.size == 300 }
        val before = (0 until 300).associate { "f$it" to inode("f$it") }
        shell("for f in $PHONE/f*; do printf yy >> \$f; done")
        var replaced = 0
        // two descriptors for each, of half of those an app may have
        val most = File("/proc/self/limits").readLines().first { it.startsWith("Max open files") }.split(Regex("\\s{2,}"))[1].toInt() / 4 - 8
        for ((name, first) in before) {
            if (replaced >= most) break
            assertEquals(0, ask("REFRESH", shadow(name).path))
            assertEquals(3L, shadow(name).length())
            if (inode(name) != first) replaced++
            assertEquals(name, first, shown(inode(name)))
        }
        assertTrue("$replaced replaced", replaced >= minOf(300 - 256, most))
        // one that was replaced stays
        val after = before.keys.take(minOf(300, most)).associateWith { inode(it) }.filter { (name, now) -> now != before[name] }
        shell("for f in $PHONE/f*; do printf z >> \$f; done")
        for ((name, now) in after) {
            assertEquals(0, ask("REFRESH", shadow(name).path))
            assertEquals(4L, shadow(name).length())
            assertEquals(now, inode(name))
        }
    }

    @Test fun aFileKeepsItsNumberWhenItIsFirstWrittenInASession() {
        shell("printf older > $PHONE/save.dat")
        list { shadow("save.dat").exists() }
        start()
        val before = inode("save.dat")
        assertEquals(0, ask("OPEN", shadow("save.dat").path, "${OsConstants.O_WRONLY or OsConstants.O_TRUNC}") { fd ->
            assertEquals(before, shown(inode("save.dat")))
            Os.write(fd, "newer save".toByteArray(), 0, 10)
        })
        assertEquals(0, ask("REFRESH", shadow("save.dat").path))
        assertEquals(before, shown(inode("save.dat")))
        assertEquals(10L, shadow("save.dat").length())
        assertEquals("newer save", shell("cat $PHONE/save.dat"))
    }

    /** phone_file's state */
    private fun state(inode: Long): Long {
        val table = ByteBuffer.wrap(File(base.path + ".ids").readBytes()).order(ByteOrder.LITTLE_ENDIAN)
        var slot = PhoneFolderIds.fileSlotOf(inode)
        while (true) {
            val at = PhoneFolderIds.SLOTS * 16 + slot * 32
            val key = table.getLong(at)
            if (key == 0L) return 0
            if (key == inode && table.getLong(at + 8) == Os.stat(tree.path).st_dev) return table.getLong(at + 24)
            slot = (slot + 1) % PhoneFolderIds.FILES
        }
    }

    private val writeNew = "${OsConstants.O_WRONLY or OsConstants.O_CREAT}"

    @Test fun whatAProgramWritesIsSeenWhenItIsAskedFor() {
        var held: FileDescriptor? = null
        assertEquals(0, ask("OPEN", shadow("save.dat").path, writeNew) { held = Os.dup(it) })
        assertEquals(PhoneFolderIds.WRITING, state(inode("save.dat")))
        for (n in 1L..200L) {
            Os.write(held!!, ByteArray(3), 0, 3)
            assertEquals(0, ask("REFRESH", shadow("save.dat").path))
            assertEquals(3 * n, shadow("save.dat").length())
        }
        // left alone for longer than it is followed, and written again
        Thread.sleep(6500)
        Os.write(held!!, ByteArray(3), 0, 3)
        assertEquals(PhoneFolderIds.WRITING, state(inode("save.dat")))
        assertEquals(0, ask("REFRESH", shadow("save.dat").path))
        assertEquals(603L, shadow("save.dat").length())
        Os.close(held!!)
    }

    @Test fun aFileAnotherAppPutInPlaceOfAWrittenOneIsTheOneSeen() {
        var held: FileDescriptor? = null
        assertEquals(0, ask("OPEN", shadow("save.dat").path, writeNew) { held = Os.dup(it) })
        Os.write(held!!, ByteArray(3), 0, 3)
        shell("printf 'another file' > $PHONE/new; mv $PHONE/new $PHONE/save.dat")
        assertEquals(0, ask("REFRESH", shadow("save.dat").path))
        assertEquals(12L, shadow("save.dat").length())
        Os.write(held!!, ByteArray(3), 0, 3)
        assertEquals(0, ask("REFRESH", shadow("save.dat").path))
        assertEquals(12L, shadow("save.dat").length())
        Os.close(held!!)
    }

    @Test fun theAppKeepsNoDescriptorThatWritesAProgramsFile() {
        var file = 0L to 0L
        assertEquals(0, ask("OPEN", shadow("save.dat").path, writeNew) { fd -> file = Os.fstat(fd).let { it.st_dev to it.st_ino } })
        fun writing() = File("/proc/self/fd").list()!!.filter { fd ->
            val there = runCatching { Os.stat("/proc/self/fd/$fd") }.getOrNull()
            there != null && (there.st_dev to there.st_ino) == file && File("/proc/self/fdinfo/$fd").readLines()
                .first { it.startsWith("flags:") }.substringAfter(':').trim().toLong(8).toInt() and OsConstants.O_ACCMODE != 0
        }
        // the answer is there a moment before the app has let go of what it sent. It would follow the file for 5 s.
        val end = System.currentTimeMillis() + 2000
        while (runCatching { writing() }.getOrDefault(listOf("")).isNotEmpty()) {
            assertTrue("still open to be written", System.currentTimeMillis() < end)
            Thread.sleep(20)
        }
    }

    @Test fun aNewFileDoesNotGetTheNumberOfARemovedOne() {
        val given = HashSet<Long>()
        val inodes = HashSet<Long>()
        var reused = 0
        for (i in 0 until 60) {
            assertEquals(0, ask("OPEN", shadow("f$i").path, writeNew))
            if (!inodes.add(inode("f$i"))) reused++
            assertTrue("f$i", given.add(shown(inode("f$i"))))
            assertEquals(0, ask("UNLINK", shadow("f$i").path))
        }
        org.junit.Assume.assumeTrue("the storage gives no inode again", reused > 0)
    }

    @Test fun nothingIsTouchedWhenPlaceholdersCannotBeTold() {
        bridge!!.close()
        leave("data.txt") { it.writeText("data"); Os.chmod(it.path, 0) }
        val probe = File(context.filesDir, "phonefolders.probe")
        File(probe, "in the way").mkdirs()
        try {
            assertNull(PhoneFolderBridge.start(context, PhoneFolders.list(context)) { true })
        } finally {
            probe.deleteRecursively()
        }
        assertEquals(4L, shadow("data.txt").length())
        start()
        // it cannot be read as the program left it, so it is kept rather than put on the phone
        val kept = File(recovery, "$NAME/data.txt")
        waitFor("the file kept") { kept.exists() }
        Os.chmod(kept.path, 0b110_000_000)
        assertEquals("data", kept.readText())
    }

    private fun interrupted(placed: Boolean) {
        bridge!!.close()
        val staged = ".dd-rename-1"
        shell("printf original > $PHONE/$staged; printf another > $PHONE/save.dat")
        val key = tree.name
        fun line(kind: String) = listOf(key, kind, staged, "", "", "save.dat", "save.dat").joinToString("\t") + "\n"
        File(context.filesDir, "phonefolders.journal").writeText(line("REPLACED") + if (placed) line("PLACED") else "")
        start()
        waitFor("the staged file's end") { staged !in onPhone() }
    }

    @Test fun aRenameThatWasCutShortKeepsBothFiles() {
        interrupted(placed = false)
        assertEquals("another", shell("cat $PHONE/save.dat"))
        assertEquals(2, onPhone().size)
        assertTrue(onPhone().any { it != "save.dat" && shell("cat '$PHONE/$it'") == "original" })
    }

    @Test fun aRenameCutShortAfterItWasDoneRemovesTheReplacedFile() {
        interrupted(placed = true)
        assertEquals(setOf("save.dat"), onPhone())
        assertEquals("another", shell("cat $PHONE/save.dat"))
    }

    @Test fun aHalfCopiedRescueIsRemovedThoughAnotherEntryCannotBeFinished() {
        bridge!!.close()
        val staged = ".dd-rename-" + java.util.UUID.randomUUID()
        shell("printf par > $PHONE/$staged; printf whole > $PHONE/save.dat")
        val key = tree.name
        fun line(kind: String, name: String, parent: String) =
            listOf(key, kind, name, parent, parent, "save.dat", "save.dat").joinToString("\t") + "\n"
        val unreachable = line("REPLACED", ".dd-rename-gone", "no such folder")
        File(context.filesDir, "phonefolders.journal").writeText(unreachable + line("RESCUING", staged, ""))
        start()
        waitFor("the part's end") { staged !in onPhone() }
        assertEquals(setOf("save.dat"), onPhone())
        assertEquals("whole", shell("cat $PHONE/save.dat"))
        assertEquals(unreachable, File(context.filesDir, "phonefolders.journal").readText())
    }

    private companion object {
        const val NAME = "DroidDeckTest"
        const val PATH = "/storage/emulated/0/$NAME"
        const val PHONE = "/sdcard/$NAME"
    }
}
