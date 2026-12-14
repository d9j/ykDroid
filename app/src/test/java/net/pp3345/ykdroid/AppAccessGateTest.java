package net.pp3345.ykdroid;

import org.junit.Test;
import static org.junit.Assert.*;

public final class AppAccessGateTest {
    @Test public void lockedAppScreensRequireEntryAuthentication() {
        String[] screens = {"HomeActivity", "SavedKeysActivity", "VaultSettingsActivity", "BackupCenterActivity",
                "PasskeyActivity", "PasskeyQrActivity", "UsbEmulationActivity", "WirelessUsbActivity",
                "NfcEmulationActivity", "KeyManagerActivity", "KeyOperationActivity"};
        for (String screen : screens) {
            AppAccessGate gate = new AppAccessGate();
            assertTrue(screen, gate.request(screen, false, 1));
        }
    }

    @Test public void validSessionSkipsEntryAuthentication() {
        AppAccessGate gate = new AppAccessGate();
        assertFalse(gate.request("HomeActivity", true, 1));
        assertFalse(gate.request("SavedKeysActivity", true, 1));
        assertTrue(gate.request("SavedKeysActivity", false, 1));
    }

    @Test public void authenticationRecoveryAndExternalRequestsKeepTheirOwnControls() {
        AppAccessGate gate = new AppAccessGate();
        String[] excluded = {"VaultAccessActivity", "DeviceUnlockActivity", "VaultRecoveryActivity",
                "ChangePasswordActivity", "ChallengeResponseActivity", "SavedKeyResponseActivity"};
        for (String screen : excluded) assertFalse(screen, gate.request(screen, false, 1));
        assertTrue(gate.request("HomeActivity", false, 1));
    }

    @Test public void startingAndResumingCannotOpenDuplicateAuthenticationPages() {
        AppAccessGate gate = new AppAccessGate();
        assertTrue(gate.request("HomeActivity", false, 1));
        assertFalse(gate.request("HomeActivity", false, 1));
        assertTrue(gate.authenticationOpened(1));
        assertFalse(gate.request("SavedKeysActivity", false, 1));
        assertFalse(gate.authenticationOpened(1));
        gate.authenticationClosed(1);
        assertFalse(gate.request("HomeActivity", true, 1));
        assertTrue(gate.request("HomeActivity", false, 1));
    }

    @Test public void passwordEnrollmentAlsoSuppressesASecondEntryPage() {
        AppAccessGate gate = new AppAccessGate();
        assertTrue(gate.authenticationOpened(1));
        assertFalse(gate.request("VaultSettingsActivity", false, 1));
        gate.authenticationClosed(1);
        assertTrue(gate.request("VaultSettingsActivity", false, 1));
    }

    @Test public void failedNavigationCanRetryOnTheNextResume() {
        AppAccessGate gate = new AppAccessGate();
        assertTrue(gate.request("HomeActivity", false, 1));
        gate.launchFailed(1);
        assertTrue(gate.request("HomeActivity", false, 1));
    }

    @Test public void expiredSessionRequiresAuthenticationInsteadOfBeingRevivedByResume() {
        VaultTimeout timeout = new VaultTimeout(60000);
        AppAccessGate gate = new AppAccessGate();
        timeout.unlock(100);
        assertFalse(gate.request("HomeActivity", !timeout.expired(50100), 1));
        assertTrue(timeout.expired(60100));
        assertFalse(timeout.touch(60100));
        assertTrue(gate.request("HomeActivity", !timeout.expired(60100), 1));
    }

    @Test public void backgroundExpiryWaitsForAProtectedScreenToResume() {
        AppAccessGate gate = new AppAccessGate();
        // No foreground screen means there is no request; the next protected
        // resume observes the expired shared-vault state.
        assertFalse(gate.request("DeviceUnlockActivity", false, 1));
        assertTrue(gate.request("SavedKeysActivity", false, 1));
    }

    @Test public void cancellingEntrySuppressesNavigationWhileTheTaskCloses() {
        AppAccessGate gate = new AppAccessGate();
        gate.authenticationOpened(1);
        gate.cancelEntry(1);
        gate.authenticationClosed(1);
        assertFalse(gate.request("HomeActivity", false, 1));
        assertFalse(gate.request("SavedKeysActivity", false, 1));
        gate.taskDestroyed(1);
        assertTrue(gate.request("HomeActivity", false, 1));
    }

    @Test public void separateCallerTasksDoNotDismissEachOthersAuthentication() {
        AppAccessGate gate = new AppAccessGate();
        assertTrue(gate.authenticationOpened(1));
        assertTrue(gate.authenticationOpened(2));
        gate.cancelEntry(1);
        gate.authenticationClosed(1);
        assertFalse(gate.request("HomeActivity", false, 1));
        assertFalse(gate.request("HomeActivity", false, 2));
        gate.authenticationClosed(2);
        assertTrue(gate.request("HomeActivity", false, 2));
    }
}
