package net.pp3345.ykdroid.backup;

import org.junit.BeforeClass;
import org.junit.AfterClass;
import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

import static org.junit.Assert.*;

public class BackupCodecTest {
    private static final char[] PASSWORD = "a long backup passphrase \u00E9\u4E2D\uD83D\uDD11".toCharArray();
    private static byte[] encrypted;
    private static byte[] referenceKey;

    @AfterClass
    public static void wipeFixtures() {
        Arrays.fill(PASSWORD, '\0');
        if (referenceKey != null) Arrays.fill(referenceKey, (byte) 0);
        if (encrypted != null) Arrays.fill(encrypted, (byte) 0);
    }

    @BeforeClass
    public static void createPortableFixture() throws Exception {
        byte[] secret = new byte[20];
        for (int i = 0; i < secret.length; i++) secret[i] = (byte) (i + 1);
        HmacProfile profile = new HmacProfile("profile-one", "Main key \u4E2D", 2, true, secret, 1234567);
        try {
            encrypted = BackupCodec.encrypt(Collections.singletonList(profile), PASSWORD);
        } finally {
            profile.destroy();
            Arrays.fill(secret, (byte) 0);
        }
        // Independent consumer of the documented portable header, at the full production work factor.
        PBEKeySpec keySpec = new PBEKeySpec(PASSWORD, Arrays.copyOfRange(encrypted, 16, 32),
                ByteBuffer.wrap(encrypted, 12, 4).getInt(), 256);
        try {
            referenceKey = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1")
                    .generateSecret(keySpec).getEncoded();
        } finally {
            keySpec.clearPassword();
        }
    }

    @Test
    public void roundTripRestoresProfilesAndDoesNotModifyCallerArrays() throws Exception {
        byte[] fileCopy = encrypted.clone();
        char[] passwordCopy = PASSWORD.clone();
        List<HmacProfile> profiles = BackupCodec.decrypt(fileCopy, passwordCopy);
        try {
            assertEquals(1, profiles.size());
            HmacProfile profile = profiles.get(0);
            assertEquals("profile-one", profile.getId());
            assertEquals("Main key \u4E2D", profile.getLabel());
            assertEquals(2, profile.getSlot());
            assertTrue(profile.isTouchRequired());
            assertEquals(1234567, profile.getCreatedAt());
            byte[] expected = new byte[20];
            for (int i = 0; i < expected.length; i++) expected[i] = (byte) (i + 1);
            assertArrayEquals(expected, profile.getSecret());
            assertArrayEquals(encrypted, fileCopy);
            assertArrayEquals(PASSWORD, passwordCopy);
            assertThrows(UnsupportedOperationException.class, () -> profiles.add(profile));
        } finally {
            for (HmacProfile profile : profiles) profile.destroy();
        }
    }

    @Test
    public void standardJceCanReadTheFileAndUnicodePasswordWithoutAndroid() throws Exception {
        assertEquals("YKDKEYBK", new String(encrypted, 0, 8, StandardCharsets.US_ASCII));
        assertEquals(1400000, ByteBuffer.wrap(encrypted, 12, 4).getInt());
        assertEquals(encrypted.length - 48, ByteBuffer.wrap(encrypted, 44, 4).getInt());
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(referenceKey, "AES"),
                new GCMParameterSpec(128, Arrays.copyOfRange(encrypted, 32, 44)));
        cipher.updateAAD(encrypted, 0, 48);
        byte[] plaintext = cipher.doFinal(encrypted, 48, encrypted.length - 48);
        try {
            assertArrayEquals(profilePayload(1, 2, 1, 1, 1234567,
                    "profile-one".getBytes(StandardCharsets.UTF_8), "Main key \u4E2D".getBytes(StandardCharsets.UTF_8), 20),
                    plaintext);
            assertFalse(new String(encrypted, StandardCharsets.ISO_8859_1).contains("profile-one"));
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    @Test
    public void independentlyWrittenEmptyVaultCanBeRestored() throws Exception {
        byte[] portableFile = authenticatePayload(ByteBuffer.allocate(4).putInt(0).array());
        assertTrue(BackupCodec.decrypt(portableFile, PASSWORD).isEmpty());
    }

    @Test
    public void restoresPythonGeneratedFixtureWithEmojiAndNonAsciiPassword() throws Exception {
        // Generated independently by hashlib.pbkdf2_hmac and PyCryptodome AES.MODE_GCM.
        // Fixed salt/nonce belong only to this interoperability fixture, never production encryption.
        byte[] fixture = fromHex("594b444b4559424b0101010000155cc0000102030405060708090a0b0c0d0e0f"
                + "202122232425262728292a2b00000050e120b3314f60e15b72f127ab59e676fc7ee76d59"
                + "549532da12c1f28d828122d292b241b690fec089add3466fc2a8906e092f3b6e06a1764b"
                + "bbbf8241e5d252b71e50ad78857ed8c8d7ffd3464263e5b7");
        char[] password = "Recovery\uD83D\uDD11-\u6771\u4EAC-2026!".toCharArray();
        List<HmacProfile> restored = BackupCodec.decrypt(fixture, password);
        try {
            assertEquals(1, restored.size());
            HmacProfile profile = restored.get(0);
            assertEquals("fixture-v1", profile.getId());
            assertEquals("\u6771\u4EAC recovery", profile.getLabel());
            assertEquals(2, profile.getSlot());
            assertTrue(profile.isTouchRequired());
            assertEquals(1700000000000L, profile.getCreatedAt());
            byte[] secret = new byte[20];
            for (int i = 0; i < secret.length; i++) secret[i] = (byte) i;
            assertArrayEquals(secret, profile.getSecret());
        } finally {
            Arrays.fill(password, '\0');
            Arrays.fill(fixture, (byte) 0);
            for (HmacProfile profile : restored) profile.destroy();
        }
    }

    @Test
    public void createsFreshSaltAndNonceForEveryEncryption() throws Exception {
        byte[] second = BackupCodec.encrypt(Collections.emptyList(), PASSWORD);
        assertFalse(Arrays.equals(Arrays.copyOfRange(encrypted, 16, 32), Arrays.copyOfRange(second, 16, 32)));
        assertFalse(Arrays.equals(Arrays.copyOfRange(encrypted, 32, 44), Arrays.copyOfRange(second, 32, 44)));
    }

    @Test
    public void rejectsWrongPasswordBodyTamperAndHeaderTamper() {
        assertThrows(BackupCodec.BackupException.class,
                () -> BackupCodec.decrypt(encrypted, "another long passphrase".toCharArray()));
        for (int index : new int[]{16, 32, 48, encrypted.length - 1}) {
            byte[] changed = encrypted.clone();
            changed[index] ^= 1;
            assertThrows(BackupCodec.BackupException.class, () -> BackupCodec.decrypt(changed, PASSWORD));
        }
    }

    @Test
    public void rejectsBadEnvelopeAndUnsupportedWorkFactorBeforeDerivation() {
        for (byte[] invalid : new byte[][]{null, new byte[0], new byte[64],
                new byte[BackupCodec.MAX_FILE_SIZE + 1], Arrays.copyOf(encrypted, encrypted.length - 1),
                Arrays.copyOf(encrypted, encrypted.length + 1)}) {
            assertThrows(BackupCodec.BackupException.class, () -> BackupCodec.decrypt(invalid, PASSWORD));
        }
        for (int index : new int[]{0, 8, 9, 10, 11, 12, 44}) {
            byte[] changed = encrypted.clone();
            changed[index] ^= 1;
            assertThrows(BackupCodec.BackupException.class, () -> BackupCodec.decrypt(changed, PASSWORD));
        }
        byte[] highIterations = encrypted.clone();
        ByteBuffer.wrap(highIterations, 12, 4).putInt(Integer.MAX_VALUE);
        assertThrows(BackupCodec.BackupException.class, () -> BackupCodec.decrypt(highIterations, PASSWORD));
    }

    @Test
    public void rejectsInvalidPasswordAndProfileInputs() {
        for (char[] password : new char[][]{null, new char[0], "short".toCharArray(), new char[1025],
                "long-invalid-\uD800".toCharArray()}) {
            assertThrows(BackupCodec.BackupException.class,
                    () -> BackupCodec.encrypt(Collections.emptyList(), password));
        }
        assertThrows(BackupCodec.BackupException.class, () -> BackupCodec.encrypt(null, PASSWORD));
        assertThrows(BackupCodec.BackupException.class,
                () -> BackupCodec.encrypt(Collections.singletonList(null), PASSWORD));
        HmacProfile profile = HmacProfile.generate("Key", 1, false);
        try {
            assertThrows(BackupCodec.BackupException.class,
                    () -> BackupCodec.encrypt(Arrays.asList(profile, profile), PASSWORD));
            assertThrows(BackupCodec.BackupException.class,
                    () -> BackupCodec.encrypt(Collections.nCopies(101, profile), PASSWORD));
            profile.destroy();
            assertThrows(BackupCodec.BackupException.class,
                    () -> BackupCodec.encrypt(Collections.singletonList(profile), PASSWORD));
        } finally {
            profile.destroy();
        }
    }

    @Test
    public void rejectsAuthenticatedInvalidCountsAndTrailingData() throws Exception {
        for (int count : new int[]{-1, 101}) {
            byte[] malformed = authenticatePayload(ByteBuffer.allocate(4).putInt(count).array());
            assertThrows(BackupCodec.BackupException.class, () -> BackupCodec.decrypt(malformed, PASSWORD));
        }
        byte[] trailing = authenticatePayload(new byte[]{0, 0, 0, 0, 42});
        assertThrows(BackupCodec.BackupException.class, () -> BackupCodec.decrypt(trailing, PASSWORD));
    }

    @Test
    public void rejectsAuthenticatedMalformedProfileRecords() throws Exception {
        byte[] id = "id".getBytes(StandardCharsets.UTF_8);
        byte[] label = "Key".getBytes(StandardCharsets.UTF_8);
        byte[][] payloads = {
                profilePayload(1, 3, 0, 1, 1, id, label, 20),
                profilePayload(1, 1, 2, 1, 1, id, label, 20),
                profilePayload(1, 1, 0, 0, 1, id, label, 20),
                profilePayload(1, 1, 0, 1, -1, id, label, 20),
                profilePayload(1, 1, 0, 1, 1, id, new byte[]{(byte) 0xff}, 20),
                profilePayload(1, 1, 0, 1, 1, id, label, 19),
                profilePayload(1, 1, 0, 1, 1, id, new byte[513], 20)
        };
        for (byte[] payload : payloads) {
            byte[] malformed = authenticatePayload(payload);
            assertThrows(BackupCodec.BackupException.class, () -> BackupCodec.decrypt(malformed, PASSWORD));
        }
    }

    @Test
    public void rejectsDuplicateIdsInAuthenticatedPayload() throws Exception {
        byte[] record = profilePayload(1, 1, 0, 1, 1,
                "id".getBytes(StandardCharsets.UTF_8), "Key".getBytes(StandardCharsets.UTF_8), 20);
        byte[] payload = new byte[4 + 2 * (record.length - 4)];
        ByteBuffer.wrap(payload).putInt(2).put(record, 4, record.length - 4).put(record, 4, record.length - 4);
        byte[] malformed = authenticatePayload(payload);
        assertThrows(BackupCodec.BackupException.class, () -> BackupCodec.decrypt(malformed, PASSWORD));
    }

    private static byte[] authenticatePayload(byte[] payload) throws Exception {
        byte[] header = Arrays.copyOf(encrypted, 48);
        ByteBuffer.wrap(header, 44, 4).putInt(payload.length + 16);
        // Fresh nonce for each independently produced fixture under the shared fixture key.
        byte[] nonce = new byte[12];
        new java.security.SecureRandom().nextBytes(nonce);
        System.arraycopy(nonce, 0, header, 32, 12);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(referenceKey, "AES"),
                new GCMParameterSpec(128, Arrays.copyOfRange(header, 32, 44)));
        cipher.updateAAD(header);
        byte[] ciphertext = cipher.doFinal(payload);
        byte[] file = Arrays.copyOf(header, header.length + ciphertext.length);
        System.arraycopy(ciphertext, 0, file, header.length, ciphertext.length);
        return file;
    }

    private static byte[] fromHex(String value) {
        byte[] bytes = new byte[value.length() / 2];
        for (int i = 0; i < bytes.length; i++) {
            bytes[i] = (byte) Integer.parseInt(value.substring(i * 2, i * 2 + 2), 16);
        }
        return bytes;
    }

    private static byte[] profilePayload(int count, int slot, int touch, int variableLength, long time,
                                         byte[] id, byte[] label, int secretLength) throws Exception {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        DataOutputStream output = new DataOutputStream(bytes);
        output.writeInt(count);
        output.writeShort(id.length);
        output.write(id);
        output.writeShort(label.length);
        output.write(label);
        output.writeByte(slot);
        output.writeByte(touch);
        output.writeByte(variableLength);
        output.writeLong(time);
        for (int i = 0; i < secretLength; i++) output.writeByte(i + 1);
        output.flush();
        return bytes.toByteArray();
    }
}
