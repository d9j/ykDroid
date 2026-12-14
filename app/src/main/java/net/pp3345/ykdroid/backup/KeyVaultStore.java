package net.pp3345.ykdroid.backup;

import android.content.Context;
import android.util.AtomicFile;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.Arrays;

/** Stores only portable encrypted backups in app-private storage excluded from Android backups. */
public final class KeyVaultStore {
    private static final Object LOCK = new Object();
    private final File base;
    private final AtomicFile file;

    public KeyVaultStore(Context context) {
        if (context == null) {
            throw new IllegalArgumentException("An application context is required.");
        }
        File directory = context.getNoBackupFilesDir();
        if (directory == null) {
            throw new IllegalStateException("Private vault storage is unavailable.");
        }
        base = new File(directory, "hmac-profiles.ykb");
        file = new AtomicFile(base);
    }

    public boolean exists() {
        synchronized (LOCK) {
            return base.exists() || new File(base.getPath() + ".bak").exists();
        }
    }

    /** Returns a new encrypted byte array suitable for direct export; no decryption occurs. */
    public byte[] readEncrypted() throws IOException {
        synchronized (LOCK) {
            try (FileInputStream input = file.openRead()) {
                long length = input.getChannel().size();
                if (length < 0 || length > BackupCodec.MAX_FILE_SIZE) {
                    throw new IOException("The vault exceeds the 1 MiB limit.");
                }
                byte[] bytes = new byte[(int) length];
                boolean success = false;
                try {
                    int offset = 0;
                    while (offset < bytes.length) {
                        int read = input.read(bytes, offset, bytes.length - offset);
                        if (read < 0) {
                            throw new IOException("The vault file is incomplete.");
                        }
                        offset += read;
                    }
                    if (input.read() != -1) {
                        throw new IOException("The vault changed while it was being read.");
                    }
                    BackupCodec.validateEnvelope(bytes);
                    success = true;
                    return bytes;
                } finally {
                    if (!success) {
                        Arrays.fill(bytes, (byte) 0);
                    }
                }
            }
        }
    }

    /** Atomically replaces the vault with a bounded encrypted envelope. Authenticate imports first. */
    public void saveEncrypted(byte[] encrypted) throws IOException {
        BackupCodec.validateEnvelope(encrypted);
        byte[] snapshot = encrypted.clone();
        try {
            BackupCodec.validateEnvelope(snapshot);
            synchronized (LOCK) {
                FileOutputStream output = null;
                try {
                    output = file.startWrite();
                    output.write(snapshot);
                    // Explicit sync makes durability failures visible before AtomicFile commits.
                    output.getFD().sync();
                    file.finishWrite(output);
                } catch (IOException | RuntimeException e) {
                    if (output != null) {
                        file.failWrite(output);
                    }
                    throw e;
                }
            }
        } finally {
            Arrays.fill(snapshot, (byte) 0);
        }
    }
}
