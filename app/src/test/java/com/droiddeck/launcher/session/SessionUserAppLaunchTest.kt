package com.droiddeck.launcher.session

import android.content.Intent
import com.droiddeck.launcher.FrontEndActivity
import com.droiddeck.launcher.R
import com.droiddeck.launcher.runtime.LinuxRuntimeInstaller
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.LooperMode
import org.robolectric.shadows.ShadowToast

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [33])
@LooperMode(LooperMode.Mode.PAUSED)
class SessionUserAppLaunchTest {
    private val context = RuntimeEnvironment.getApplication()

    @After fun tearDown() {
        SessionState.running = false
        SessionState.phase = SessionPhase.IDLE
        SessionState.stopRequested = false
        SessionState.sessionId = null
        SessionState.program = null
        SessionState.mode = SessionService.MODE_STEAM
    }

    private fun saved() = context.getSharedPreferences("user_app_launches", 0).contains("one")

    private fun start(): Pair<SessionService, Intent> {
        FrontEndActivity.SavedUserAppLaunches.put(context, "one")
        SessionState.phase = SessionPhase.STARTING_GUEST
        SessionService.start(context, SessionService.MODE_RUN, "/bin/true", userAppLaunch = "one")
        return Robolectric.buildService(SessionService::class.java).get() to shadowOf(context).nextStartedService
    }

    @Test fun aStartDuringMaintenanceIsRefused() {
        SessionState.phase = SessionPhase.IDLE
        val maintenance = LinuxRuntimeInstaller.beginMaintenance(context, "")
        val (service, start) = start()
        assertTrue(maintenance.run(null) { service.onStartCommand(start, 0, 1); null })
        assertNotNull(shadowOf(service).lastForegroundNotification)
        assertEquals(1, shadowOf(service).stopSelfId)
        assertEquals(context.getString(R.string.session_wait_removal), ShadowToast.getTextOfLatestToast())
        assertFalse(SessionState.running)
        assertFalse(saved())
        // its screen closes
        assertTrue(SessionState.stopRequested)
        assertEquals(SessionPhase.IDLE, SessionState.phase)
    }

    @Test fun aLaunchStaysSavedUntilItsSessionHasBegun() {
        val (service, start) = start()
        assertTrue(saved())
        // the session itself needs the native libraries
        assertThrows(Throwable::class.java) { service.onStartCommand(start, 0, 1) }
        assertTrue(SessionState.running)
        assertFalse(saved())
    }
}
