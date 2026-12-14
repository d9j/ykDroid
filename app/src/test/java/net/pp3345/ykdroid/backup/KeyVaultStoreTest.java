package net.pp3345.ykdroid.backup;

import android.content.Context;
import android.util.AtomicFile;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.mockito.MockedConstruction;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.util.Arrays;

import static org.junit.Assert.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

/** Unit checks exercise store I/O against files while replacing the Android AtomicFile boundary. */
public class KeyVaultStoreTest {
    @Rule public TemporaryFolder temporary = new TemporaryFolder();

    @Test
    public void storesCiphertextInNoBackupDirectoryAndExportsIdenticalBytes() throws Exception {
        Context context = mock(Context.class);
        File directory = temporary.newFolder("no_backup");
        File base = new File(directory, "hmac-profiles.ykb");
        when(context.getNoBackupFilesDir()).thenReturn(directory);
        try (MockedConstruction<AtomicFile> files = mockConstruction(AtomicFile.class, (file, construction) -> {
            assertEquals(base, construction.arguments().get(0));
            when(file.startWrite()).thenAnswer(invocation -> new FileOutputStream(base));
            doAnswer(invocation -> { ((FileOutputStream) invocation.getArgument(0)).close(); return null; })
                    .when(file).finishWrite(any(FileOutputStream.class));
            when(file.openRead()).thenAnswer(invocation -> new FileInputStream(base));
        })) {
            KeyVaultStore store = new KeyVaultStore(context);
            assertFalse(store.exists());
            byte[] ciphertext = encryptedEnvelope();
            store.saveEncrypted(ciphertext);
            assertTrue(store.exists());
            assertArrayEquals(ciphertext, Files.readAllBytes(base.toPath()));
            byte[] exported = store.readEncrypted();
            assertArrayEquals(ciphertext, exported);
            assertNotSame(ciphertext, exported);
            exported[16] ^= 1;
            assertArrayEquals(ciphertext, store.readEncrypted());
            verify(files.constructed().get(0)).finishWrite(any(FileOutputStream.class));
            verify(context, never()).getFilesDir();
        }
    }

    @Test
    public void invokesAtomicRollbackWhenWriteFailsAndLeavesExistingVault() throws Exception {
        Context context = mock(Context.class);
        File directory = temporary.newFolder("no_backup");
        File base = new File(directory, "hmac-profiles.ykb");
        when(context.getNoBackupFilesDir()).thenReturn(directory);
        byte[] original = encryptedEnvelope();
        Files.write(base.toPath(), original);
        FileOutputStream stream = mock(FileOutputStream.class);
        doThrow(new IOException("Simulated disk-full error")).when(stream).write(any(byte[].class));
        try (MockedConstruction<AtomicFile> files = mockConstruction(AtomicFile.class, (file, construction) -> {
            when(file.startWrite()).thenReturn(stream);
            when(file.openRead()).thenAnswer(invocation -> new FileInputStream(base));
        })) {
            KeyVaultStore store = new KeyVaultStore(context);
            assertThrows(IOException.class, () -> store.saveEncrypted(encryptedEnvelope()));
            verify(files.constructed().get(0)).failWrite(stream);
            verify(files.constructed().get(0), never()).finishWrite(any(FileOutputStream.class));
            assertArrayEquals(original, store.readEncrypted());
        }
    }

    @Test
    public void rejectsPlaintextAndOversizedFilesWithoutReplacingVault() throws Exception {
        Context context = mock(Context.class);
        File directory = temporary.newFolder("no_backup");
        File base = new File(directory, "hmac-profiles.ykb");
        when(context.getNoBackupFilesDir()).thenReturn(directory);
        byte[] original = encryptedEnvelope();
        Files.write(base.toPath(), original);
        try (MockedConstruction<AtomicFile> files = mockConstruction(AtomicFile.class, (file, construction) ->
                when(file.openRead()).thenAnswer(invocation -> new FileInputStream(base)))) {
            KeyVaultStore store = new KeyVaultStore(context);
            for (byte[] invalid : new byte[][]{null, new byte[0], new byte[68],
                    new byte[BackupCodec.MAX_FILE_SIZE + 1]}) {
                assertThrows(IOException.class, () -> store.saveEncrypted(invalid));
            }
            verify(files.constructed().get(0), never()).startWrite();
            assertArrayEquals(original, store.readEncrypted());
            Files.write(base.toPath(), new byte[BackupCodec.MAX_FILE_SIZE + 1]);
            assertThrows(IOException.class, store::readEncrypted);
        }
    }

    @Test
    public void recognizesAtomicBackupAndRejectsCorruptStoredEnvelope() throws Exception {
        Context context = mock(Context.class);
        File directory = temporary.newFolder("no_backup");
        File base = new File(directory, "hmac-profiles.ykb");
        when(context.getNoBackupFilesDir()).thenReturn(directory);
        Files.write(new File(base.getPath() + ".bak").toPath(), encryptedEnvelope());
        try (MockedConstruction<AtomicFile> ignored = mockConstruction(AtomicFile.class, (file, construction) ->
                when(file.openRead()).thenAnswer(invocation -> new FileInputStream(base)))) {
            KeyVaultStore store = new KeyVaultStore(context);
            assertTrue(store.exists());
            Files.write(base.toPath(), new byte[68]);
            assertThrows(IOException.class, store::readEncrypted);
        }
    }

    private static byte[] encryptedEnvelope() {
        byte[] result = new byte[68];
        ByteBuffer buffer = ByteBuffer.wrap(result);
        buffer.put(new byte[]{'Y', 'K', 'D', 'K', 'E', 'Y', 'B', 'K'})
                .put((byte) 1).put((byte) 1).put((byte) 1).put((byte) 0)
                .putInt(BackupCodec.PBKDF2_ITERATIONS);
        byte[] random = new byte[28];
        new java.security.SecureRandom().nextBytes(random);
        buffer.put(random).putInt(20);
        Arrays.fill(result, 48, result.length, (byte) 0x55);
        // Store checks the format boundary. Import must authenticate with BackupCodec before saving.
        return result;
    }
}
