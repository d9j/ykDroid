package net.pp3345.ykdroid.fido.hybrid;

import android.annotation.SuppressLint;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** CTAP 2.2 section 11.5 QR-initiated hybrid key derivation and BLE advertisements. */
public final class HybridCrypto {
    public static final String BLE_SERVICE_UUID = "0000fff9-0000-1000-8000-00805f9b34fb";
    private static final BigInteger P = new BigInteger("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16);
    private static final BigInteger B = new BigInteger("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16);
    private static final BigInteger THREE = BigInteger.valueOf(3);

    private HybridCrypto() { }

    public static byte[] tunnelId(byte[] qrSecret) throws GeneralSecurityException {
        requireLength(qrSecret, 16, "QR secret");
        return derive(qrSecret, null, 2, 16);
    }

    public static byte[] derivePsk(byte[] qrSecret, byte[] advertPlaintext) throws GeneralSecurityException {
        requireLength(qrSecret, 16, "QR secret");
        requireAdvertPlaintext(advertPlaintext);
        return derive(qrSecret, advertPlaintext, 3, 32);
    }

    public static byte[] createAdvertPlaintext(byte[] nonce, byte[] routingId, int serverId) {
        requireLength(nonce, 10, "Connection nonce");
        requireLength(routingId, 3, "Routing identifier");
        if (serverId < 0 || serverId > 65535 || (serverId >= 2 && serverId < 256)) {
            throw new IllegalArgumentException("Unknown tunnel server identifier");
        }
        byte[] result = new byte[16];
        System.arraycopy(nonce, 0, result, 1, 10);
        System.arraycopy(routingId, 0, result, 11, 3);
        result[14] = (byte) serverId;
        result[15] = (byte) (serverId >>> 8);
        return result;
    }

    // CTAP 2.2 requires single-block AES plus a separate HMAC for proximity EIDs.
    // This construction is never used for vault encryption.
    @SuppressLint("GetInstance")
    public static byte[] encryptAdvert(byte[] qrSecret, byte[] plaintext) throws GeneralSecurityException {
        requireLength(qrSecret, 16, "QR secret");
        requireAdvertPlaintext(plaintext);
        byte[] eidKey = derive(qrSecret, null, 1, 64);
        byte[] aesKey = Arrays.copyOf(eidKey, 32);
        byte[] macKey = Arrays.copyOfRange(eidKey, 32, 64);
        byte[] tag = null;
        try {
            Cipher cipher = Cipher.getInstance("AES/ECB/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(aesKey, "AES"));
            byte[] result = Arrays.copyOf(cipher.doFinal(plaintext), 20);
            tag = hmac(macKey, Arrays.copyOf(result, 16));
            System.arraycopy(tag, 0, result, 16, 4);
            return result;
        } finally { wipe(eidKey); wipe(aesKey); wipe(macKey); wipe(tag); }
    }

    /** Authenticates before decrypting. Invalid authentication and reserved bits fail closed. */
    // The same protocol-mandated, authenticated single-block EID construction.
    @SuppressLint("GetInstance")
    public static byte[] decryptAdvert(byte[] qrSecret, byte[] advert) throws GeneralSecurityException {
        requireLength(qrSecret, 16, "QR secret");
        requireLength(advert, 20, "BLE advertisement");
        byte[] eidKey = derive(qrSecret, null, 1, 64);
        byte[] aesKey = Arrays.copyOf(eidKey, 32);
        byte[] macKey = Arrays.copyOfRange(eidKey, 32, 64);
        byte[] expected = null;
        byte[] plaintext = null;
        try {
            expected = hmac(macKey, Arrays.copyOf(advert, 16));
            if (!MessageDigest.isEqual(Arrays.copyOf(expected, 4), Arrays.copyOfRange(advert, 16, 20))) {
                throw new GeneralSecurityException("Invalid hybrid advertisement authentication");
            }
            Cipher cipher = Cipher.getInstance("AES/ECB/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(aesKey, "AES"));
            plaintext = cipher.doFinal(advert, 0, 16);
            try { requireAdvertPlaintext(plaintext); }
            catch (IllegalArgumentException e) { throw new GeneralSecurityException("Invalid hybrid advertisement format", e); }
            byte[] result = plaintext;
            plaintext = null;
            return result;
        } finally { wipe(eidKey); wipe(aesKey); wipe(macKey); wipe(expected); wipe(plaintext); }
    }

    /** Assigned domains 0 and 1, or the standard deterministic hashed-domain construction. */
    public static String decodeTunnelServerDomain(int serverId) throws GeneralSecurityException {
        if (serverId == 0) return "cable.ua5v.com";
        if (serverId == 1) return "cable.auth.com";
        if (serverId < 256 || serverId > 65535) throw new IllegalArgumentException("Unknown tunnel server identifier");
        byte[] prefix = "caBLEv2 tunnel server domain".getBytes(StandardCharsets.US_ASCII);
        byte[] input = Arrays.copyOf(prefix, prefix.length + 3);
        input[prefix.length] = (byte) serverId;
        input[prefix.length + 1] = (byte) (serverId >>> 8);
        byte[] hash = sha256(input);
        long value = 0;
        for (int i = 0; i < 8; i++) value |= (hash[i] & 255L) << (i * 8);
        int suffix = (int) (value & 3);
        value >>>= 2;
        StringBuilder domain = new StringBuilder("cable.");
        String alphabet = "abcdefghijklmnopqrstuvwxyz234567";
        while (value != 0) { domain.append(alphabet.charAt((int) (value & 31))); value >>>= 5; }
        return domain.append(new String[]{".com", ".org", ".net", ".info"}[suffix]).toString();
    }

    static byte[] derive(byte[] secret, byte[] salt, int purpose, int length) throws GeneralSecurityException {
        if (purpose < 1 || purpose > 3) throw new IllegalArgumentException("Unsupported hybrid key purpose");
        return hkdf(secret, salt, new byte[]{(byte) purpose, 0, 0, 0}, length);
    }

    static byte[] hkdf(byte[] input, byte[] salt, byte[] info, int length) throws GeneralSecurityException {
        if (input == null || length < 1 || length > 255 * 32) throw new IllegalArgumentException("Invalid HKDF input");
        byte[] extract = hmac(salt == null || salt.length == 0 ? new byte[32] : salt, input);
        byte[] previous = new byte[0];
        byte[] result = new byte[length];
        try {
            int offset = 0;
            for (int block = 1; offset < length; block++) {
                byte[] material = new byte[previous.length + info.length + 1];
                System.arraycopy(previous, 0, material, 0, previous.length);
                System.arraycopy(info, 0, material, previous.length, info.length);
                material[material.length - 1] = (byte) block;
                byte[] next;
                try { next = hmac(extract, material); } finally { wipe(material); }
                wipe(previous);
                previous = next;
                int count = Math.min(32, length - offset);
                System.arraycopy(previous, 0, result, offset, count);
                offset += count;
            }
            return result;
        } finally { wipe(extract); wipe(previous); }
    }

    static byte[] hmac(byte[] key, byte[] input) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(input);
    }

    static byte[] sha256(byte[] input) throws GeneralSecurityException {
        return MessageDigest.getInstance("SHA-256").digest(input);
    }

    static byte[] aesGcm(boolean encrypt, byte[] key, byte[] nonce, byte[] aad, byte[] input) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(encrypt ? Cipher.ENCRYPT_MODE : Cipher.DECRYPT_MODE,
                new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        cipher.updateAAD(aad);
        return cipher.doFinal(input);
    }

    static KeyPair generateP256() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair();
    }

    /** Rejects noncanonical points, infinity, coordinates outside the field, and off-curve points. */
    static PublicKey parseP256(byte[] encoded) throws GeneralSecurityException {
        if (encoded == null || !((encoded.length == 33 && (encoded[0] == 2 || encoded[0] == 3))
                || (encoded.length == 65 && encoded[0] == 4))) throw new GeneralSecurityException("Invalid P-256 public key encoding");
        BigInteger x = new BigInteger(1, Arrays.copyOfRange(encoded, 1, 33));
        if (x.compareTo(P) >= 0) throw new GeneralSecurityException("Invalid P-256 coordinate");
        BigInteger rhs = x.modPow(THREE, P).subtract(x.multiply(THREE)).add(B).mod(P);
        BigInteger y;
        if (encoded.length == 33) {
            y = rhs.modPow(P.add(BigInteger.ONE).shiftRight(2), P);
            if (!y.multiply(y).mod(P).equals(rhs)) throw new GeneralSecurityException("P-256 point is not on the curve");
            if (y.testBit(0) != (encoded[0] == 3)) y = P.subtract(y);
        } else y = new BigInteger(1, Arrays.copyOfRange(encoded, 33, 65));
        if (y.compareTo(P) >= 0 || !y.multiply(y).mod(P).equals(rhs)) throw new GeneralSecurityException("P-256 point is not on the curve");
        AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
        parameters.init(new ECGenParameterSpec("secp256r1"));
        ECParameterSpec curve = parameters.getParameterSpec(ECParameterSpec.class);
        return KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(new ECPoint(x, y), curve));
    }

    static byte[] uncompressed(PublicKey publicKey) {
        ECPoint point = ((ECPublicKey) publicKey).getW();
        byte[] encoded = new byte[65];
        encoded[0] = 4;
        fixedCoordinate(point.getAffineX(), encoded, 1);
        fixedCoordinate(point.getAffineY(), encoded, 33);
        return encoded;
    }

    private static void fixedCoordinate(BigInteger coordinate, byte[] output, int offset) {
        byte[] value = coordinate.toByteArray();
        int source = Math.max(0, value.length - 32);
        System.arraycopy(value, source, output, offset + 32 - (value.length - source), value.length - source);
    }

    static byte[] ecdh(KeyPair ours, PublicKey peer) throws GeneralSecurityException {
        KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
        agreement.init(ours.getPrivate());
        agreement.doPhase(peer, true);
        byte[] result = agreement.generateSecret();
        if (result.length != 32) { wipe(result); throw new GeneralSecurityException("Unexpected P-256 shared secret length"); }
        return result;
    }

    static void requireLength(byte[] value, int length, String field) {
        if (value == null || value.length != length) throw new IllegalArgumentException(field + " must contain " + length + " bytes");
    }

    private static void requireAdvertPlaintext(byte[] value) {
        requireLength(value, 16, "Advertisement plaintext");
        if (value[0] != 0) throw new IllegalArgumentException("Unsupported hybrid advertisement flags");
        int serverId = (value[14] & 255) | ((value[15] & 255) << 8);
        if (serverId >= 2 && serverId < 256) throw new IllegalArgumentException("Unknown tunnel server identifier");
    }

    static void wipe(byte[] bytes) { if (bytes != null) Arrays.fill(bytes, (byte) 0); }
}
