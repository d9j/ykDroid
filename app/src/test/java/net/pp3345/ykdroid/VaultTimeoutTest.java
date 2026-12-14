package net.pp3345.ykdroid;

import org.junit.Test;
import static org.junit.Assert.*;

public class VaultTimeoutTest {
    @Test public void expiresAtSelectedDeadlineIncludingTimeAsleep() {
        for (long duration : VaultTimeout.DURATIONS) {
            VaultTimeout timeout = new VaultTimeout(duration);
            assertEquals(-1, timeout.remaining(100));
            timeout.unlock(100);
            assertFalse(timeout.expired(100 + duration - 1));
            assertTrue(timeout.expired(100 + duration));
            assertEquals(0, timeout.remaining(100 + duration + 5000));
        }
    }
    @Test public void userActivityExtendsLiveSessionButCannotReviveExpiredSession() {
        VaultTimeout timeout = new VaultTimeout(60000);
        timeout.unlock(100);
        assertTrue(timeout.touch(50100));
        assertFalse(timeout.expired(60100));
        assertTrue(timeout.expired(110100));
        assertFalse(timeout.touch(110100));
        assertTrue(timeout.expired(110101));
        timeout.lock();
        assertFalse(timeout.touch(120000));
        assertEquals(-1, timeout.remaining(120000));
    }
    @Test public void changingDurationUsesLastActivityAndRejectsInvalidPreferences() {
        VaultTimeout timeout = new VaultTimeout(3600000);
        timeout.unlock(100);
        timeout.setDuration(60000);
        assertTrue(timeout.expired(60100));
        assertThrows(IllegalArgumentException.class, () -> timeout.setDuration(0));
        assertThrows(IllegalArgumentException.class, () -> timeout.setDuration(Long.MAX_VALUE));
    }
}
