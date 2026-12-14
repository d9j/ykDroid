package net.pp3345.ykdroid.backup;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Password-encrypted, portable backup format v1. No Android Keystore or device identifiers are used.
 * All integers are big endian. The complete 48-byte header is authenticated as GCM AAD:
 * magic "YKDKEYBK" (8), version (1), KDF ID (1), cipher ID (1), reserved (1),
 * PBKDF2 iterations (4), salt (16), nonce (12), ciphertext/tag byte length (4).
 * KDF 1 is PBKDF2-HMAC-SHA1 with 1,400,000 iterations and 256-bit output; cipher 1 is
 * AES-256-GCM with a 128-bit tag. Passwords use UTF-8 without Unicode normalization.
 * Plaintext: profile count (4), then each profile's ID and label (unsigned 16-bit UTF-8
 * byte length followed by bytes), slot (1), touch flag (1), variable-length flag (1,
 * always 1), creation milliseconds (8), and HMAC secret (20). Trailing bytes are rejected.
 * Java/provider internal key copies cannot be explicitly erased; owned temporary arrays are wiped.
 */
public final class BackupCodec {
    public static final int MIN_PASSWORD_LENGTH = net.pp3345.ykdroid.PasswordPolicy.MIN_LENGTH;
    public static final int MAX_PASSWORD_LENGTH = 1024;
    public static final int MAX_FILE_SIZE = 1024 * 1024;
    public static final int MAX_PROFILES = 100;
    public static final int PBKDF2_ITERATIONS = 1400000;
    static final int HEADER_SIZE = 48;
    private static final int TAG_BYTES = 16;
    private static final byte[] MAGIC = "YKDKEYBK".getBytes(StandardCharsets.US_ASCII);

    private BackupCodec() { }

    public static byte[] encrypt(List<HmacProfile> profiles, char[] password) throws BackupException {
        validatePassword(password, true);
        byte[] plaintext = null;
        byte[] key = null;
        byte[] salt = new byte[16];
        byte[] nonce = new byte[12];
        char[] passwordCopy = password.clone();
        try {
            plaintext = serialize(profiles);
            SecureRandom random = new SecureRandom();
            random.nextBytes(salt);
            random.nextBytes(nonce);
            byte[] header = makeHeader(salt, nonce, plaintext.length + TAG_BYTES);
            key = deriveKey(passwordCopy, salt);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
            cipher.updateAAD(header);
            byte[] ciphertext = cipher.doFinal(plaintext);
            try {
                byte[] result = new byte[header.length + ciphertext.length];
                System.arraycopy(header, 0, result, 0, header.length);
                System.arraycopy(ciphertext, 0, result, header.length, ciphertext.length);
                return result;
            } finally {
                wipe(ciphertext);
            }
        } catch (GeneralSecurityException e) {
            throw new BackupException("Backup encryption is unavailable on this device.", e);
        } finally {
            Arrays.fill(passwordCopy, '\0');
            wipe(key);
            wipe(plaintext);
            wipe(salt);
            wipe(nonce);
        }
    }

    public static List<HmacProfile> decrypt(byte[] file, char[] password) throws BackupException {
        return decrypt(file,password,null);
    }

    /** Local unlock only; portable backups never contain this key cache. */
    public static List<HmacProfile> decrypt(byte[] file,char[] password,net.pp3345.ykdroid.VaultKeyCache keys) throws BackupException {
        validateEnvelope(file);
        validatePassword(password, false);
        // Isolate parsing/authentication from a caller mutating the input concurrently.
        byte[] snapshot = file.clone();
        char[] passwordCopy = password.clone();
        byte[] salt = Arrays.copyOfRange(snapshot, 16, 32);
        byte[] nonce = Arrays.copyOfRange(snapshot, 32, 44);
        byte[] key = null;
        byte[] plaintext = null;
        try {
            validateEnvelope(snapshot);
            key = keys==null?deriveKey(passwordCopy,salt):keys.derive(net.pp3345.ykdroid.VaultKeyCache.PROFILES,passwordCopy,salt);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
            cipher.updateAAD(snapshot, 0, HEADER_SIZE);
            plaintext = cipher.doFinal(snapshot, HEADER_SIZE, snapshot.length - HEADER_SIZE);
            return deserialize(plaintext);
        } catch (AEADBadTagException e) {
            throw new BackupException("The password is incorrect or the backup has been changed.", e);
        } catch (GeneralSecurityException e) {
            throw new BackupException("Could not decrypt this backup.", e);
        } finally {
            Arrays.fill(passwordCopy, '\0');
            wipe(snapshot);
            wipe(salt);
            wipe(nonce);
            wipe(key);
            wipe(plaintext);
        }
    }

    /** Checks the bounded envelope only; authenticity requires decrypting with the password. */
    static void validateEnvelope(byte[] file) throws BackupException {
        if (file == null || file.length < HEADER_SIZE + TAG_BYTES + 4 || file.length > MAX_FILE_SIZE) {
            throw new BackupException("The backup is incomplete or exceeds the 1 MiB limit.");
        }
        ByteBuffer header = ByteBuffer.wrap(file, 0, HEADER_SIZE);
        for (byte magicByte : MAGIC) {
            if (header.get() != magicByte) {
                throw new BackupException("This is not a ykDroid key backup.");
            }
        }
        if (header.get() != 1 || header.get() != 1 || header.get() != 1 || header.get() != 0) {
            throw new BackupException("This backup format or encryption version is not supported.");
        }
        // V1 has one fixed work factor: reject maliciously high values before expensive derivation.
        if (header.getInt() != PBKDF2_ITERATIONS) {
            throw new BackupException("This backup uses an unsupported password derivation setting.");
        }
        header.position(44);
        int ciphertextLength = header.getInt();
        if (ciphertextLength != file.length - HEADER_SIZE) {
            throw new BackupException("The backup is truncated or contains unexpected extra data.");
        }
    }

    private static void validatePassword(char[] password, boolean creating) throws BackupException {
        if (password == null || password.length == 0 || password.length > MAX_PASSWORD_LENGTH
                || (creating && password.length < MIN_PASSWORD_LENGTH)) {
            throw new BackupException(creating ? "Use a backup password of " + MIN_PASSWORD_LENGTH + " to 1024 characters."
                    : "Enter the backup password (at most 1024 characters).");
        }
        // Reject unpaired surrogates so every platform derives the same UTF-8 password bytes.
        for (int i = 0; i < password.length; i++) {
            if (Character.isHighSurrogate(password[i])) {
                if (++i >= password.length || !Character.isLowSurrogate(password[i])) {
                    throw new BackupException("The backup password contains invalid Unicode.");
                }
            } else if (Character.isLowSurrogate(password[i])) {
                throw new BackupException("The backup password contains invalid Unicode.");
            }
        }
    }

    private static byte[] deriveKey(char[] password, byte[] salt) throws GeneralSecurityException {
        PBEKeySpec spec = new PBEKeySpec(password, salt, PBKDF2_ITERATIONS, 256);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1").generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword();
        }
    }

    private static byte[] makeHeader(byte[] salt, byte[] nonce, int ciphertextLength) {
        return ByteBuffer.allocate(HEADER_SIZE).put(MAGIC)
                .put((byte) 1).put((byte) 1).put((byte) 1).put((byte) 0)
                .putInt(PBKDF2_ITERATIONS).put(salt).put(nonce).putInt(ciphertextLength).array();
    }

    private static byte[] serialize(List<HmacProfile> profiles) throws BackupException {
        if (profiles == null || profiles.size() > MAX_PROFILES) {
            throw new BackupException("A vault can contain at most " + MAX_PROFILES + " key profiles.");
        }
        List<HmacProfile> snapshot = new ArrayList<>(profiles);
        if (snapshot.size() > MAX_PROFILES) {
            throw new BackupException("A vault can contain at most " + MAX_PROFILES + " key profiles.");
        }
        WipingOutputStream bytes = new WipingOutputStream();
        Set<String> identifiers = new HashSet<>();
        try {
            DataOutputStream output = new DataOutputStream(bytes);
            output.writeInt(snapshot.size());
            for (HmacProfile profile : snapshot) {
                if (profile == null || !identifiers.add(profile.getId())) {
                    throw new BackupException("Every key profile must have a unique identifier.");
                }
                writeText(output, profile.getId());
                writeText(output, profile.getLabel());
                output.writeByte(profile.getSlot());
                output.writeByte(profile.isTouchRequired() ? 1 : 0);
                output.writeByte(1);
                output.writeLong(profile.getCreatedAt());
                byte[] secret = profile.getSecret();
                try {
                    output.write(secret);
                } finally {
                    wipe(secret);
                }
            }
            output.flush();
            if (bytes.size() > MAX_FILE_SIZE - HEADER_SIZE - TAG_BYTES) {
                throw new BackupException("The backup exceeds the 1 MiB limit.");
            }
            return bytes.toByteArray();
        } catch (IOException e) {
            if (e instanceof BackupException) {
                throw (BackupException) e;
            }
            throw new BackupException("Could not encode key profiles.", e);
        } catch (IllegalStateException e) {
            throw new BackupException("A key profile is locked. Unlock the vault again.", e);
        } finally {
            bytes.wipe();
        }
    }

    private static List<HmacProfile> deserialize(byte[] plaintext) throws BackupException {
        List<HmacProfile> profiles = new ArrayList<>();
        Set<String> identifiers = new HashSet<>();
        boolean success = false;
        try {
            DataInputStream input = new DataInputStream(new ByteArrayInputStream(plaintext));
            int count = input.readInt();
            if (count < 0 || count > MAX_PROFILES) {
                throw new BackupException("The backup contains an invalid number of key profiles.");
            }
            for (int i = 0; i < count; i++) {
                String id = readText(input, HmacProfile.MAX_ID_BYTES);
                String label = readText(input, HmacProfile.MAX_LABEL_BYTES);
                int slot = input.readUnsignedByte();
                int touch = input.readUnsignedByte();
                int variableLength = input.readUnsignedByte();
                long createdAt = input.readLong();
                if (touch > 1 || variableLength != 1 || !identifiers.add(id)) {
                    throw new BackupException("The backup contains an invalid key configuration.");
                }
                byte[] secret = new byte[HmacProfile.SECRET_LENGTH];
                try {
                    input.readFully(secret);
                    profiles.add(new HmacProfile(id, label, slot, touch == 1, secret, createdAt));
                } finally {
                    wipe(secret);
                }
            }
            if (input.read() != -1) {
                throw new BackupException("The backup contains unexpected extra profile data.");
            }
            success = true;
            return Collections.unmodifiableList(profiles);
        } catch (IOException | IllegalArgumentException e) {
            if (e instanceof BackupException) {
                throw (BackupException) e;
            }
            throw new BackupException("The backup contains malformed key profile data.", e);
        } finally {
            if (!success) {
                for (HmacProfile profile : profiles) {
                    profile.destroy();
                }
            }
        }
    }

    private static void writeText(DataOutputStream output, String value) throws IOException {
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        try {
            output.writeShort(bytes.length);
            output.write(bytes);
        } finally {
            wipe(bytes);
        }
    }

    private static String readText(DataInputStream input, int maxBytes) throws IOException {
        int length = input.readUnsignedShort();
        if (length == 0 || length > maxBytes || length > input.available()) {
            throw new BackupException("The backup contains an invalid profile name or identifier.");
        }
        byte[] bytes = new byte[length];
        try {
            input.readFully(bytes);
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException e) {
            throw new BackupException("The backup contains invalid UTF-8 profile text.", e);
        } finally {
            wipe(bytes);
        }
    }

    private static void wipe(byte[] bytes) {
        if (bytes != null) {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    private static final class WipingOutputStream extends ByteArrayOutputStream {
        // The bounded profile format fits without resizing, which would leave old plaintext copies.
        WipingOutputStream() {
            super(4 + MAX_PROFILES * (4 + HmacProfile.MAX_ID_BYTES + HmacProfile.MAX_LABEL_BYTES + 3 + 8 + 20));
        }
        void wipe() { Arrays.fill(buf, (byte) 0); }
    }

    public static final class BackupException extends IOException {
        public BackupException(String message) { super(message); }
        public BackupException(String message, Throwable cause) { super(message, cause); }
    }
}
