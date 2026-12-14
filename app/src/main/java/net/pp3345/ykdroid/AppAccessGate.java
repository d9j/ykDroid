package net.pp3345.ykdroid;

import java.util.HashSet;
import java.util.Set;

/** Navigation state only; the shared vault remains the authority for authentication. */
final class AppAccessGate {
    private final Set<Integer> requested = new HashSet<>();
    private final Set<Integer> showing = new HashSet<>();
    private final Set<Integer> closing = new HashSet<>();

    static boolean protects(String activityName) {
        switch (activityName) {
            case "HomeActivity":
            case "SavedKeysActivity":
            case "VaultSettingsActivity":
            case "BackupCenterActivity":
            case "PasskeyActivity":
            case "PasskeyQrActivity":
            case "UsbEmulationActivity":
            case "WirelessUsbActivity":
            case "NfcEmulationActivity":
            case "KeyManagerActivity":
            case "KeyOperationActivity":
                return true;
            default:
                // Authentication, recovery, password changes and caller-owned requests
                // keep their own authorization and cancellation controls.
                return false;
        }
    }

    boolean request(String activityName, boolean unlocked, int taskId) {
        if (!protects(activityName) || unlocked || requested.contains(taskId) || showing.contains(taskId) || closing.contains(taskId)) return false;
        requested.add(taskId);
        return true;
    }

    boolean authenticationOpened(int taskId) {
        if (showing.contains(taskId)) return false;
        requested.remove(taskId);
        showing.add(taskId);
        return true;
    }

    void authenticationClosed(int taskId) { requested.remove(taskId); showing.remove(taskId); }
    void launchFailed(int taskId) { requested.remove(taskId); }
    void cancelEntry(int taskId) { closing.add(taskId); }
    void taskDestroyed(int taskId) { requested.remove(taskId); showing.remove(taskId); closing.remove(taskId); }
}
