package net.pp3345.ykdroid;

import net.pp3345.ykdroid.backup.BackupCodec;
import net.pp3345.ykdroid.backup.HmacProfile;

import java.io.IOException;
import java.util.Arrays;
import java.util.List;

/** Removes one local challenge-response profile only after its encrypted replacement is durable. */
final class HmacKeyDeletion {
    /** Implementations must atomically replace the file, leaving the old file intact on failure. */
    interface Store { void saveEncrypted(byte[] bytes) throws IOException; }
    interface CommitCheck { void check() throws IOException; }

    private HmacKeyDeletion() { }

    static boolean delete(String profileId, long expectedGeneration, Store store, CommitCheck authorized)
            throws IOException {
        if (profileId == null || profileId.isEmpty() || store == null || authorized == null)
            throw new IOException("Invalid challenge-response key deletion request.");
        List<HmacProfile> updated = null;
        char[] password = null;
        byte[] encrypted = null;
        boolean transferred = false;
        try {
            synchronized (VaultSession.class) {
                requireSession(expectedGeneration);
                authorized.check();
                // A callback may itself expire or replace this session.
                requireSession(expectedGeneration);
                updated = VaultSession.copyProfiles();
                HmacProfile removed = null;
                for (HmacProfile profile : updated) {
                    if (profileId.equals(profile.getId())) { removed = profile; break; }
                }
                if (removed == null) return false;
                updated.remove(removed);
                removed.destroy();
                password = VaultSession.password();
            }

            // PBKDF2 must not hold the session monitor: auto-lock can erase the live vault promptly.
            encrypted = BackupCodec.encrypt(updated, password);
            synchronized (VaultSession.class) {
                requireSession(expectedGeneration);
                authorized.check();
                requireSession(expectedGeneration);
                store.saveEncrypted(encrypted);
                VaultSession.unlock(updated, password);
                transferred = true;
            }
            return true;
        } finally {
            if (password != null) Arrays.fill(password, '\0');
            if (encrypted != null) Arrays.fill(encrypted, (byte) 0);
            if (!transferred && updated != null) for (HmacProfile profile : updated) profile.destroy();
        }
    }

    private static void requireSession(long expectedGeneration) throws IOException {
        if (!VaultSession.isUnlocked() || VaultSession.generation() != expectedGeneration
                || Thread.currentThread().isInterrupted())
            throw new IOException("The vault session expired. Unlock it again.");
    }
}
