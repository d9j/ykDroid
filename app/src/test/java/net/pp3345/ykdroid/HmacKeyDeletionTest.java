package net.pp3345.ykdroid;

import net.pp3345.ykdroid.backup.BackupCodec;
import net.pp3345.ykdroid.backup.HmacProfile;

import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.Assert.*;

public class HmacKeyDeletionTest {
    @Rule public TemporaryFolder temporary = new TemporaryFolder();
    private char[] password;
    private FileStore store;

    @Before public void startLocked() throws IOException {
        VaultSession.lock();
        password = "unchanged internal profile password".toCharArray();
        store = new FileStore(new File(temporary.getRoot(), "profiles.ykb"));
    }

    @After public void eraseSession() {
        VaultSession.lock();
        Arrays.fill(password, '\0');
        Thread.interrupted();
    }

    @Test public void deletesOnlyExactIdWithDuplicateNamesAndSurvivesReload() throws Exception {
        HmacProfile first = profile("first-id", "Same name", 2, true, 11, 100);
        HmacProfile second = profile("second-id", "Same name", 1, false, 22, 200);
        start(first, second);
        long generation = VaultSession.generation();

        assertTrue(HmacKeyDeletion.delete(first.getId(), generation, store, () -> { }));
        assertEquals(generation + 1, VaultSession.generation());
        assertThrows(IllegalStateException.class, first::getSecret);
        assertRemainingSecond();
        assertSessionPassword(password);
        assertArrayEquals(new byte[store.submitted.length], store.submitted);

        VaultSession.lock();
        byte[] disk = Files.readAllBytes(store.file.toPath());
        List<HmacProfile> reloaded = BackupCodec.decrypt(disk, password);
        try { VaultSession.unlock(reloaded, password); }
        finally { Arrays.fill(disk, (byte) 0); }
        assertRemainingSecond();
        assertSessionPassword(password);
    }

    @Test public void lastKeyLeavesEncryptedEmptyVaultUnderSamePassword() throws Exception {
        start(profile("only", "My key", 2, true, 11, 100));
        assertTrue(HmacKeyDeletion.delete("only", VaultSession.generation(), store, () -> { }));
        assertTrue(store.file.isFile());
        assertTrue(VaultSession.isUnlocked());
        assertTrue(VaultSession.profiles().isEmpty());
        assertSessionPassword(password);
        byte[] disk = Files.readAllBytes(store.file.toPath());
        try {
            assertTrue(BackupCodec.decrypt(disk, password).isEmpty());
            char[] wrongPassword = "a different profile password".toCharArray();
            try { assertThrows(IOException.class, () -> BackupCodec.decrypt(disk, wrongPassword)); }
            finally { Arrays.fill(wrongPassword, '\0'); }
        } finally { Arrays.fill(disk, (byte) 0); }
    }

    @Test public void failedAtomicWritePreservesDiskLiveKeyAndPassword() throws Exception {
        HmacProfile original = profile("only", "My key", 2, true, 11, 100);
        start(original);
        byte[] disk = Files.readAllBytes(store.file.toPath());
        long generation = VaultSession.generation();
        store.failCommit = true;
        try {
            assertThrows(IOException.class,
                    () -> HmacKeyDeletion.delete("only", generation, store, () -> { }));
            assertArrayEquals(disk, Files.readAllBytes(store.file.toPath()));
            assertEquals(generation, VaultSession.generation());
            assertSame(original, VaultSession.profiles().get(0));
            assertSecret(original, 11);
            assertSessionPassword(password);
            assertFalse(store.staged.exists());
            assertArrayEquals(new byte[store.submitted.length], store.submitted);
        } finally { Arrays.fill(disk, (byte) 0); }
    }

    @Test public void canceledCommitLeavesDiskAndMemoryUnchanged() throws Exception {
        HmacProfile original = profile("only", "My key", 2, true, 11, 100);
        start(original);
        byte[] disk = Files.readAllBytes(store.file.toPath());
        long generation = VaultSession.generation();
        AtomicInteger checks = new AtomicInteger();
        try {
            assertThrows(IOException.class, () -> HmacKeyDeletion.delete("only", generation, store, () -> {
                if (checks.incrementAndGet() == 2) throw new IOException("Canceled");
            }));
            assertEquals(2, checks.get());
            assertEquals(1, store.writes);
            assertArrayEquals(disk, Files.readAllBytes(store.file.toPath()));
            assertEquals(generation, VaultSession.generation());
            assertSame(original, VaultSession.profiles().get(0));
            assertSecret(original, 11);
        } finally { Arrays.fill(disk, (byte) 0); }
    }

    @Test public void lockDuringCommitCheckCannotPersistOrReviveSession() throws Exception {
        start(profile("only", "My key", 2, true, 11, 100));
        byte[] disk = Files.readAllBytes(store.file.toPath());
        long generation = VaultSession.generation();
        AtomicInteger checks = new AtomicInteger();
        try {
            assertThrows(IOException.class, () -> HmacKeyDeletion.delete("only", generation, store, () -> {
                if (checks.incrementAndGet() == 2) VaultSession.lock();
            }));
            assertFalse(VaultSession.isUnlocked());
            assertTrue(VaultSession.profiles().isEmpty());
            assertEquals(1, store.writes);
            assertArrayEquals(disk, Files.readAllBytes(store.file.toPath()));
        } finally { Arrays.fill(disk, (byte) 0); }
    }

    @Test public void replacedSessionDuringCommitCheckCannotBeOverwritten() throws Exception {
        start(profile("only", "My key", 2, true, 11, 100));
        byte[] disk = Files.readAllBytes(store.file.toPath());
        char[] replacementPassword = "replacement profile password".toCharArray();
        HmacProfile replacement = profile("replacement", "New vault", 1, false, 33, 300);
        long generation = VaultSession.generation();
        AtomicInteger checks = new AtomicInteger();
        try {
            assertThrows(IOException.class, () -> HmacKeyDeletion.delete("only", generation, store, () -> {
                if (checks.incrementAndGet() == 2)
                    VaultSession.unlock(Collections.singletonList(replacement), replacementPassword);
            }));
            assertEquals(1, store.writes);
            assertArrayEquals(disk, Files.readAllBytes(store.file.toPath()));
            assertTrue(VaultSession.isUnlocked());
            assertSame(replacement, VaultSession.profiles().get(0));
            assertSecret(replacement, 33);
            assertSessionPassword(replacementPassword);
        } finally {
            Arrays.fill(disk, (byte) 0);
            Arrays.fill(replacementPassword, '\0');
            replacement.destroy();
        }
    }

    @Test public void missingIdDoesNotWriteOrChangeGeneration() throws Exception {
        HmacProfile original = profile("only", "My key", 2, true, 11, 100);
        start(original);
        long generation = VaultSession.generation();
        assertFalse(HmacKeyDeletion.delete("another-id", generation, store, () -> { }));
        assertEquals(1, store.writes);
        assertEquals(generation, VaultSession.generation());
        assertSame(original, VaultSession.profiles().get(0));
        assertSecret(original, 11);
    }

    @Test public void staleGenerationLockedSessionAndInterruptedWorkerRefuseWrite() throws Exception {
        start(profile("only", "My key", 2, true, 11, 100));
        long generation = VaultSession.generation();
        assertThrows(IOException.class,
                () -> HmacKeyDeletion.delete("only", generation - 1, store, () -> { }));
        Thread.currentThread().interrupt();
        try {
            assertThrows(IOException.class,
                    () -> HmacKeyDeletion.delete("only", generation, store, () -> { }));
        } finally { Thread.interrupted(); }
        VaultSession.lock();
        assertThrows(IOException.class,
                () -> HmacKeyDeletion.delete("only", generation, store, () -> { }));
        assertEquals(1, store.writes);
    }

    private void start(HmacProfile... profiles) throws Exception {
        List<HmacProfile> entries = Arrays.asList(profiles);
        byte[] encrypted = BackupCodec.encrypt(entries, password);
        try { store.saveEncrypted(encrypted); }
        finally { Arrays.fill(encrypted, (byte) 0); }
        VaultSession.unlock(entries, password);
        store.requireSessionMonitor = true;
    }

    private static void assertRemainingSecond() {
        assertEquals(1, VaultSession.profiles().size());
        HmacProfile retained = VaultSession.profiles().get(0);
        assertEquals("second-id", retained.getId());
        assertEquals("Same name", retained.getLabel());
        assertEquals(1, retained.getSlot());
        assertFalse(retained.isTouchRequired());
        assertEquals(200, retained.getCreatedAt());
        assertSecret(retained, 22);
    }

    private static void assertSessionPassword(char[] expected) {
        char[] actual = VaultSession.password();
        try { assertArrayEquals(expected, actual); }
        finally { Arrays.fill(actual, '\0'); }
    }

    private static void assertSecret(HmacProfile profile, int value) {
        byte[] actual = profile.getSecret();
        byte[] expected = new byte[20];
        Arrays.fill(expected, (byte) value);
        try { assertArrayEquals(expected, actual); }
        finally { Arrays.fill(actual, (byte) 0); Arrays.fill(expected, (byte) 0); }
    }

    private static HmacProfile profile(String id, String label, int slot, boolean touch, int value, long createdAt) {
        byte[] secret = new byte[20];
        Arrays.fill(secret, (byte) value);
        try { return new HmacProfile(id, label, slot, touch, secret, createdAt); }
        finally { Arrays.fill(secret, (byte) 0); }
    }

    /** Pure-Java boundary matching KeyVaultStore's atomic replacement contract. */
    private static final class FileStore implements HmacKeyDeletion.Store {
        final File file, staged;
        byte[] submitted;
        int writes;
        boolean failCommit, requireSessionMonitor;
        FileStore(File file) { this.file = file; staged = new File(file.getPath() + ".new"); }
        @Override public void saveEncrypted(byte[] bytes) throws IOException {
            if (requireSessionMonitor) assertTrue(Thread.holdsLock(VaultSession.class));
            submitted = bytes;
            writes++;
            try {
                try (FileOutputStream output = new FileOutputStream(staged)) {
                    output.write(bytes);
                    output.getFD().sync();
                }
                if (failCommit) throw new IOException("Simulated failed atomic commit");
                Files.move(staged.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE,
                        StandardCopyOption.REPLACE_EXISTING);
            } finally { Files.deleteIfExists(staged.toPath()); }
        }
    }
}
