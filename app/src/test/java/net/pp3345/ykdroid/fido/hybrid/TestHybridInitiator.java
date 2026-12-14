package net.pp3345.ykdroid.fido.hybrid;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPrivateKeySpec;
import java.security.spec.ECPublicKeySpec;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import static net.pp3345.ykdroid.fido.hybrid.HybridFixtures.*;
import static org.junit.Assert.*;

/** Independent browser-side JCE consumer. Does not call production crypto or Noise code. */
final class TestHybridInitiator {
    private final ECParameterSpec curve;
    private byte[] chaining = Arrays.copyOf("Noise_KNpsk0_P256_AESGCM_SHA256".getBytes(StandardCharsets.US_ASCII), 32);
    private byte[] hash = chaining.clone();
    private byte[] key;
    private byte[] writeKey;
    private byte[] readKey;
    private int writeSequence;
    private int readSequence;

    TestHybridInitiator() throws Exception {
        AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
        parameters.init(new ECGenParameterSpec("secp256r1"));
        curve = parameters.getParameterSpec(ECParameterSpec.class);
    }

    static byte[] pskFromAdvert(byte[] advert) throws Exception {
        assertEquals(20, advert.length);
        byte[] eid = kdf(hex(SECRET), null, new byte[]{1, 0, 0, 0}, 64);
        byte[] encrypted = Arrays.copyOf(advert, 16);
        assertArrayEquals(Arrays.copyOf(hmac(Arrays.copyOfRange(eid, 32, 64), encrypted), 4),
                Arrays.copyOfRange(advert, 16, 20));
        Cipher cipher = Cipher.getInstance("AES/ECB/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(Arrays.copyOf(eid, 32), "AES"));
        byte[] plaintext = cipher.doFinal(encrypted);
        assertEquals(0, plaintext[0]);
        assertArrayEquals(hex("aabbcc0000"), Arrays.copyOfRange(plaintext, 11, 16));
        return kdf(hex(SECRET), plaintext, new byte[]{3, 0, 0, 0}, 32);
    }

    byte[] initial(byte[] psk) throws Exception {
        mixHash(new byte[]{1});
        mixHash(hex(IDENTITY));
        byte[] output = kdf(psk, chaining, new byte[0], 96);
        chaining = Arrays.copyOf(output, 32);
        mixHash(Arrays.copyOfRange(output, 32, 64));
        key = Arrays.copyOfRange(output, 64, 96);
        byte[] ephemeral = Arrays.copyOf(hex(INITIAL), 65);
        mixHash(ephemeral);
        mixKey(ephemeral);
        byte[] tag = gcm(true, key, new byte[12], hash, new byte[0]);
        mixHash(tag);
        byte[] result = Arrays.copyOf(ephemeral, 81);
        System.arraycopy(tag, 0, result, 65, 16);
        return result;
    }

    void acceptReply(byte[] reply) throws Exception {
        assertEquals(81, reply.length);
        byte[] encodedPoint = Arrays.copyOf(reply, 65);
        assertEquals(4, encodedPoint[0]);
        PublicKey peer = KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(new ECPoint(
                new BigInteger(1, Arrays.copyOfRange(encodedPoint, 1, 33)),
                new BigInteger(1, Arrays.copyOfRange(encodedPoint, 33, 65))), curve));
        mixHash(encodedPoint);
        mixKey(encodedPoint);
        mixKey(ecdh(2, peer));
        mixKey(ecdh(1, peer));
        byte[] tag = Arrays.copyOfRange(reply, 65, 81);
        assertArrayEquals(new byte[0], gcm(false, key, new byte[12], hash, tag));
        mixHash(tag);
        byte[] split = kdf(new byte[0], chaining, new byte[0], 64);
        writeKey = Arrays.copyOf(split, 32);
        readKey = Arrays.copyOfRange(split, 32, 64);
    }

    byte[] encrypt(byte[] plaintext) throws Exception {
        int padding = 32 - plaintext.length % 32;
        byte[] padded = Arrays.copyOf(plaintext, plaintext.length + padding);
        padded[padded.length - 1] = (byte) (padding - 1);
        return gcm(true, writeKey, nonce(writeSequence++), new byte[0], padded);
    }

    byte[] decrypt(byte[] ciphertext) throws Exception {
        byte[] padded = gcm(false, readKey, nonce(readSequence++), new byte[0], ciphertext);
        int count = (padded[padded.length - 1] & 255) + 1;
        assertTrue(count < padded.length);
        return Arrays.copyOf(padded, padded.length - count);
    }

    private void mixHash(byte[] input) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        digest.update(hash);
        hash = digest.digest(input);
    }

    private void mixKey(byte[] input) throws Exception {
        byte[] output = kdf(input, chaining, new byte[0], 64);
        chaining = Arrays.copyOf(output, 32);
        key = Arrays.copyOfRange(output, 32, 64);
    }

    private byte[] ecdh(int scalar, PublicKey peer) throws Exception {
        PrivateKey ours = KeyFactory.getInstance("EC").generatePrivate(new ECPrivateKeySpec(BigInteger.valueOf(scalar), curve));
        KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
        agreement.init(ours);
        agreement.doPhase(peer, true);
        return agreement.generateSecret();
    }

    private static byte[] nonce(int sequence) {
        byte[] result = new byte[12];
        result[8] = (byte) (sequence >>> 24);
        result[9] = (byte) (sequence >>> 16);
        result[10] = (byte) (sequence >>> 8);
        result[11] = (byte) sequence;
        return result;
    }

    private static byte[] hmac(byte[] key, byte[] value) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(value);
    }

    private static byte[] kdf(byte[] input, byte[] salt, byte[] info, int size) throws Exception {
        byte[] extracted = hmac(salt == null ? new byte[32] : salt, input);
        byte[] previous = new byte[0];
        byte[] result = new byte[size];
        for (int block = 1, offset = 0; offset < size; block++) {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(extracted, "HmacSHA256"));
            mac.update(previous);
            mac.update(info);
            previous = mac.doFinal(new byte[]{(byte) block});
            int count = Math.min(previous.length, size - offset);
            System.arraycopy(previous, 0, result, offset, count);
            offset += count;
        }
        return result;
    }

    private static byte[] gcm(boolean encrypt, byte[] key, byte[] nonce, byte[] aad, byte[] value) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(encrypt ? Cipher.ENCRYPT_MODE : Cipher.DECRYPT_MODE,
                new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        cipher.updateAAD(aad);
        return cipher.doFinal(value);
    }
}
