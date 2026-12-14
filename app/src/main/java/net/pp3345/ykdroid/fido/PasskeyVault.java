package net.pp3345.ykdroid.fido;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/** Password-encrypted portable passkey vault. Supply Context.getNoBackupFilesDir(). */
public final class PasskeyVault {
    public static final int MIN_PASSWORD_LENGTH = net.pp3345.ykdroid.PasswordPolicy.MIN_LENGTH;
    public static final int MAX_FILE_SIZE = 1024 * 1024;
    public static final int MAX_CREDENTIALS = 200;
    private static final int ITERATIONS = 1400000;
    private static final int HEADER_SIZE = 48;
    private static final byte[] MAGIC = "YKDFIDO2".getBytes(StandardCharsets.US_ASCII);
    private final File file;
    private final File backup;
    private final File temporary;
    private final HardwareCredentialProvider hardware;
    private List<PasskeyCredential> credentials = new ArrayList<>();
    private byte[] encryptionKey;
    private byte[] salt;

    public PasskeyVault(File noBackupDirectory) { this(noBackupDirectory, null); }

    public PasskeyVault(File noBackupDirectory, HardwareCredentialProvider hardware) {
        file = new File(noBackupDirectory, "passkeys.vault");
        backup = new File(noBackupDirectory, "passkeys.vault.bak");
        temporary = new File(noBackupDirectory, "passkeys.vault.new");
        this.hardware = hardware;
    }

    public synchronized boolean exists() { return file.exists() || backup.exists(); }
    public synchronized boolean isInitialized() { return exists(); }
    public synchronized boolean isUnlocked() { return encryptionKey != null; }

    public synchronized void enroll(char[] password) throws IOException {
        if (exists()) throw new IOException("The passkey vault already exists. Unlock it first.");
        validatePassword(password, true);
        byte[] newSalt = new byte[16]; new SecureRandom().nextBytes(newSalt);
        byte[] key = derive(password, newSalt);
        try {
            persist(Collections.emptyList(), key, newSalt);
            lock(); encryptionKey = key; key = null; salt = newSalt.clone();
        } finally { wipe(key); wipe(newSalt); }
    }

    public synchronized void unlock(char[] password) throws IOException {
        unlock(password,null);
    }

    /** The cache must be session-owned or recovered from a device-authenticated envelope. */
    public synchronized void unlock(char[] password,net.pp3345.ykdroid.VaultKeyCache keys) throws IOException {
        lock();
        validatePassword(password, false);
        byte[] bytes = readFile(file.exists() ? file : backup);
        byte[] key = null;
        byte[] localSalt = null;
        List<PasskeyCredential> decoded = null;
        try {
            validateEnvelope(bytes);
            localSalt = Arrays.copyOfRange(bytes, 16, 32);
            try {
                key = keys==null?derive(password,localSalt):keys.derive(net.pp3345.ykdroid.VaultKeyCache.PASSKEYS,password,localSalt);
            } catch(GeneralSecurityException error) { throw new IOException("Could not open device keys.",error); }
            decoded = decrypt(bytes, key, false);
            encryptionKey = key; key = null;
            salt = localSalt; localSalt = null;
            credentials = decoded; decoded = null;
        } finally { wipe(bytes); wipe(key); wipe(localSalt); destroy(decoded); }
    }

    public synchronized void lock() {
        wipe(encryptionKey); encryptionKey = null; wipe(salt); salt = null;
        destroy(credentials); credentials = new ArrayList<>();
    }

    public synchronized List<PasskeyCredential> listCredentials() throws IOException {
        requireUnlocked();
        return Collections.unmodifiableList(new ArrayList<>(credentials));
    }

    synchronized List<PasskeyCredential> find(String rpId, List<byte[]> allowedIds) throws IOException {
        requireUnlocked();
        List<PasskeyCredential> matches = new ArrayList<>();
        for (PasskeyCredential credential : credentials) {
            if (!credential.getRpId().equals(rpId)) continue;
            if (allowedIds == null) {
                if (credential.isResident()) matches.add(credential);
            } else {
                for (byte[] allowed : allowedIds) if (MessageDigest.isEqual(allowed, credential.getCredentialId())) {
                    matches.add(credential); break;
                }
            }
        }
        return matches;
    }

    synchronized void add(PasskeyCredential credential) throws IOException {
        requireUnlocked();
        List<PasskeyCredential> updated = new ArrayList<>();
        List<PasskeyCredential> replaced = new ArrayList<>();
        for (PasskeyCredential existing : credentials) {
            if (MessageDigest.isEqual(existing.getCredentialId(), credential.getCredentialId())) throw new IOException("Duplicate credential.");
            if (credential.isResident() && existing.isResident() && existing.getRpId().equals(credential.getRpId()) &&
                    MessageDigest.isEqual(existing.getUserId(), credential.getUserId())) replaced.add(existing);
            else updated.add(existing);
        }
        if (updated.size() >= MAX_CREDENTIALS) throw new IOException("The passkey vault is full.");
        updated.add(credential);
        persist(updated, encryptionKey, salt);
        credentials = updated; cleanupHardware(replaced); destroy(replaced);
    }

    /** Records a successfully generated assertion, not proof that a website accepted it. */
    synchronized void recordUse(PasskeyCredential credential) throws IOException {
        requireUnlocked();
        if (!credentials.contains(credential)) throw new IOException("The passkey is no longer available.");
        long previous = credential.getLastUsedAt();
        credential.setLastUsedAt(Math.max(previous, System.currentTimeMillis()));
        try { persist(credentials, encryptionKey, salt); }
        catch (IOException | RuntimeException error) { credential.setLastUsedAt(previous); throw error; }
    }

    /** Deletes exactly one local credential, committing before erasing the in-memory key. */
    public synchronized boolean delete(byte[] credentialId, CommitCheck authorized) throws IOException {
        requireUnlocked();
        if (credentialId == null || credentialId.length != 32 || authorized == null) throw new IOException("Invalid deletion request.");
        List<PasskeyCredential> updated = new ArrayList<>(credentials);
        PasskeyCredential removed = null;
        for (PasskeyCredential credential : credentials) {
            if (MessageDigest.isEqual(credentialId, credential.getCredentialId())) { removed = credential; break; }
        }
        if (removed == null) return false;
        updated.remove(removed);
        persist(updated, encryptionKey, salt, authorized);
        credentials = updated;
        cleanupHardware(Collections.singletonList(removed));
        removed.destroy();
        return true;
    }

    /** Produces an encrypted backup. Call markBackupExported only after writing it successfully. */
    public synchronized byte[] exportBackup(char[] password) throws IOException {
        requireUnlocked(); validatePassword(password, true);
        byte[] exportSalt = new byte[16]; new SecureRandom().nextBytes(exportSalt);
        byte[] key = derive(password, exportSalt);
        List<PasskeyCredential> portable = new ArrayList<>();
        for (PasskeyCredential credential : credentials) if (credential.isBackupEligible()) portable.add(credential);
        try { return encrypt(portable, key, exportSalt, true); }
        finally { wipe(key); wipe(exportSalt); }
    }

    public synchronized void markBackupExported() throws IOException {
        requireUnlocked();
        List<PasskeyCredential> updated = new ArrayList<>();
        boolean committed = false;
        try {
            for (PasskeyCredential credential : credentials) updated.add(credential.withBackedUp());
            persist(updated, encryptionKey, salt);
            destroy(credentials); credentials = updated; committed = true;
        } finally { if (!committed) destroy(updated); }
    }

    /** Merges a backup into the unlocked vault; existing credentials are preserved. Returns added count. */
    public synchronized int importBackup(byte[] bytes, char[] password) throws IOException {
        requireUnlocked(); validatePassword(password, false);
        validateEnvelope(bytes);
        byte[] snapshot = bytes.clone();
        byte[] key = null;
        List<PasskeyCredential> imported = null;
        List<PasskeyCredential> added = new ArrayList<>();
        List<PasskeyCredential> replaced = new ArrayList<>();
        boolean committed = false;
        try {
            validateEnvelope(snapshot);
            key = derive(password, Arrays.copyOfRange(snapshot, 16, 32));
            imported = decrypt(snapshot, key, true);
            List<PasskeyCredential> updated = new ArrayList<>(credentials);
            for (PasskeyCredential candidate : imported) {
                PasskeyCredential existing = null;
                for (PasskeyCredential current : updated) if (MessageDigest.isEqual(current.getCredentialId(), candidate.getCredentialId())) {
                    existing = current; break;
                }
                if (existing != null) {
                    if (!existing.sameCredential(candidate)) throw new IOException("The backup conflicts with an existing passkey.");
                    candidate.mergeHistoryFrom(existing);
                    updated.set(updated.indexOf(existing), candidate);
                    replaced.add(existing);
                } else { updated.add(candidate); added.add(candidate); }
            }
            if (updated.size() > MAX_CREDENTIALS) throw new IOException("The merged passkey vault exceeds its capacity.");
            persist(updated, encryptionKey, salt);
            credentials = updated; destroy(replaced); committed = true;
            return added.size();
        } finally {
            wipe(snapshot); wipe(key);
            if (!committed) destroy(imported);
        }
    }

    public interface CommitCheck { void check() throws IOException; }

    /** Explicit recovery replacement, authenticated by the caller and the backup password. */
    public synchronized void restoreBackup(byte[] bytes, char[] backupPassword, char[] localPassword,
                                           CommitCheck commit) throws IOException {
        validatePassword(backupPassword, false); validatePassword(localPassword, false);
        validateEnvelope(bytes);
        byte[] snapshot=bytes.clone(), backupKey=null, localKey=null, localSalt=new byte[16];
        List<PasskeyCredential> restored=null;
        try {
            validateEnvelope(snapshot);
            backupKey=derive(backupPassword,Arrays.copyOfRange(snapshot,16,32));
            restored=decrypt(snapshot,backupKey,true);
            new SecureRandom().nextBytes(localSalt);
            localKey=derive(localPassword,localSalt);
            persist(restored,localKey,localSalt,commit);
            if (hardware != null) try { hardware.deleteAll(); } catch (IOException | GeneralSecurityException ignored) { }
            lock();
        } finally { wipe(snapshot); wipe(backupKey); wipe(localKey); wipe(localSalt); destroy(restored); }
    }

    private void requireUnlocked() throws IOException {
        if (!isUnlocked()) throw new IOException("Unlock the passkey vault first.");
    }

    private void cleanupHardware(List<PasskeyCredential> removed) {
        if (hardware == null || removed == null) return;
        for (PasskeyCredential credential : removed) if (credential != null && credential.isDeviceBound()) {
            try { hardware.delete(credential.getHardwareAlias()); }
            catch (IOException | GeneralSecurityException ignored) { /* Orphaned app-owned aliases are inert metadata-free keys. */ }
        }
    }

    private void persist(List<PasskeyCredential> records, byte[] key, byte[] localSalt) throws IOException {
        persist(records,key,localSalt,()->{ });
    }

    private void persist(List<PasskeyCredential> records, byte[] key, byte[] localSalt, CommitCheck commit) throws IOException {
        byte[] encrypted = encrypt(records, key, localSalt, false);
        try {
            File directory = file.getParentFile();
            if (!directory.isDirectory() && !directory.mkdirs()) throw new IOException("Cannot create the passkey vault directory.");
            try (FileOutputStream output = new FileOutputStream(temporary)) {
                output.write(encrypted); output.flush(); output.getFD().sync();
            }
            commit.check();
            if (file.exists()) {
                if (backup.exists() && !backup.delete()) throw new IOException("Cannot update the passkey vault safely.");
                if (!file.renameTo(backup)) throw new IOException("Cannot preserve the previous passkey vault.");
            }
            if (!temporary.renameTo(file)) {
                if (!file.exists() && backup.exists()) backup.renameTo(file);
                throw new IOException("Cannot commit the passkey vault.");
            }
            // A stale encrypted backup is safe to retain if cleanup fails.
            if (backup.exists()) backup.delete();
        } finally { wipe(encrypted); if (temporary.exists()) temporary.delete(); }
    }

    private static byte[] encrypt(List<PasskeyCredential> credentials, byte[] key, byte[] salt, boolean exported) throws IOException {
        List<Object> records = new ArrayList<>();
        byte[] plaintext = null;
        try {
            for (PasskeyCredential credential : credentials) records.add(credential.toRecord(exported));
            Map<Object, Object> payload = new LinkedHashMap<>(); payload.put(1L, 2L); payload.put(2L, records);
            plaintext = Cbor.encode(payload, MAX_FILE_SIZE - HEADER_SIZE - 16);
            byte[] nonce = new byte[12]; new SecureRandom().nextBytes(nonce);
            byte[] header = ByteBuffer.allocate(HEADER_SIZE).put(MAGIC).put((byte) 1).put((byte) 1)
                    .put((byte) 1).put((byte) 0).putInt(ITERATIONS).put(salt).put(nonce).putInt(plaintext.length + 16).array();
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
            cipher.updateAAD(header);
            byte[] ciphertext = cipher.doFinal(plaintext);
            byte[] result = Arrays.copyOf(header, header.length + ciphertext.length);
            System.arraycopy(ciphertext, 0, result, header.length, ciphertext.length);
            return result;
        } catch (GeneralSecurityException e) { throw new IOException("Passkey vault encryption is unavailable.", e); }
        finally {
            wipe(plaintext);
            for (Object object : records) wipe((byte[]) ((Map<?, ?>) object).get(6L));
        }
    }

    private static List<PasskeyCredential> decrypt(byte[] bytes, byte[] key, boolean imported) throws IOException {
        byte[] plaintext = null;
        List<PasskeyCredential> credentials = new ArrayList<>();
        boolean success = false;
        Object decoded = null;
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(128, Arrays.copyOfRange(bytes, 32, 44)));
            cipher.updateAAD(bytes, 0, HEADER_SIZE);
            plaintext = cipher.doFinal(bytes, HEADER_SIZE, bytes.length - HEADER_SIZE);
            decoded = Cbor.decode(plaintext, MAX_FILE_SIZE, 4, 10000);
            if (!(decoded instanceof Map)) throw new IOException("Invalid passkey vault data.");
            Map<?, ?> payload = (Map<?, ?>) decoded;
            if (payload.size() != 2 || (!Long.valueOf(1).equals(payload.get(1L)) && !Long.valueOf(2).equals(payload.get(1L))) || !(payload.get(2L) instanceof List)) {
                throw new IOException("Unsupported passkey vault data.");
            }
            List<?> records = (List<?>) payload.get(2L);
            if (records.size() > MAX_CREDENTIALS) throw new IOException("Too many passkeys in this backup.");
            for (Object record : records) {
                PasskeyCredential credential = PasskeyCredential.fromRecord(record, imported);
                for (PasskeyCredential previous : credentials) if (MessageDigest.isEqual(previous.getCredentialId(), credential.getCredentialId())) {
                    credential.destroy(); throw new IOException("Duplicate passkey identifier in backup.");
                }
                credentials.add(credential);
            }
            success = true; return credentials;
        } catch (AEADBadTagException e) { throw new IOException("The vault password is incorrect or the file was changed.", e); }
        catch (GeneralSecurityException e) { throw new IOException("Invalid passkey cryptographic data.", e); }
        finally {
            wipe(plaintext); wipeDecodedRecords(decoded);
            if (!success) destroy(credentials);
        }
    }

    private static void wipeDecodedRecords(Object decoded) {
        if (decoded instanceof Map) {
            Object records = ((Map<?, ?>) decoded).get(2L);
            if (records instanceof List) for (Object record : (List<?>) records) if (record instanceof Map) {
                Object privateKey = ((Map<?, ?>) record).get(6L);
                if (privateKey instanceof byte[]) wipe((byte[]) privateKey);
            }
        }
    }

    private static void validateEnvelope(byte[] bytes) throws IOException {
        if (bytes == null || bytes.length < HEADER_SIZE + 16 + 5 || bytes.length > MAX_FILE_SIZE) throw new IOException("Invalid or oversized passkey backup.");
        ByteBuffer header = ByteBuffer.wrap(bytes);
        for (byte expected : MAGIC) if (header.get() != expected) throw new IOException("This is not a passkey backup.");
        if (header.get() != 1 || header.get() != 1 || header.get() != 1 || header.get() != 0 || header.getInt() != ITERATIONS) {
            throw new IOException("Unsupported passkey backup encryption settings.");
        }
        if (ByteBuffer.wrap(bytes, 44, 4).getInt() != bytes.length - HEADER_SIZE) throw new IOException("Truncated passkey backup.");
    }

    private static byte[] derive(char[] password, byte[] salt) throws IOException {
        PBEKeySpec spec = new PBEKeySpec(password, salt, ITERATIONS, 256);
        try { return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1").generateSecret(spec).getEncoded(); }
        catch (GeneralSecurityException e) { throw new IOException("Password encryption is unavailable.", e); }
        finally { spec.clearPassword(); }
    }

    private static void validatePassword(char[] password, boolean creating) throws IOException {
        if (password == null || password.length == 0 || password.length > 1024 || (creating && password.length < MIN_PASSWORD_LENGTH)) {
            throw new IOException("Use a passkey vault password of " + MIN_PASSWORD_LENGTH + " to 1024 characters.");
        }
        for (int i = 0; i < password.length; i++) {
            if (Character.isHighSurrogate(password[i])) {
                if (++i >= password.length || !Character.isLowSurrogate(password[i])) throw new IOException("Invalid Unicode password.");
            } else if (Character.isLowSurrogate(password[i])) throw new IOException("Invalid Unicode password.");
        }
    }

    private static byte[] readFile(File source) throws IOException {
        long length = source.length();
        if (!source.isFile() || length > MAX_FILE_SIZE || length < HEADER_SIZE) throw new IOException("The passkey vault is unavailable.");
        byte[] bytes = new byte[(int) length];
        try (FileInputStream input = new FileInputStream(source)) {
            int position = 0;
            while (position < bytes.length) {
                int read = input.read(bytes, position, bytes.length - position);
                if (read < 0) throw new IOException("The passkey vault is truncated.");
                position += read;
            }
            if (input.read() != -1) throw new IOException("The passkey vault changed during reading.");
        }
        return bytes;
    }

    private static void wipe(byte[] bytes) { if (bytes != null) Arrays.fill(bytes, (byte) 0); }
    private static void destroy(List<PasskeyCredential> list) { if (list != null) for (PasskeyCredential credential : list) credential.destroy(); }
}
