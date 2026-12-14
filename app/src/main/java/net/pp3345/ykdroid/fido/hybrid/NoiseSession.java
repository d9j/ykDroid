package net.pp3345.ykdroid.fido.hybrid;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.PublicKey;
import java.util.Arrays;

/** QR-initiated Noise_KNpsk0_P256_AESGCM_SHA256 responder and sequenced tunnel encryption. */
public final class NoiseSession implements AutoCloseable {
    public static final int MAX_PLAINTEXT_SIZE = 1024 * 1024;
    private static final int HANDSHAKE_SIZE = 65 + 16;
    private static final int MAX_SEQUENCE = (1 << 24) - 1;
    private final byte[] peerIdentity;
    private byte[] psk;
    private byte[] readKey;
    private byte[] writeKey;
    private byte[] handshakeHash;
    private int readSequence;
    private int writeSequence;
    private boolean handshakeAttempted;
    private boolean ready;
    private boolean closed;

    public NoiseSession(QRHybridPayload qr, byte[] psk) {
        if (qr == null) throw new IllegalArgumentException("A parsed hybrid QR is required");
        HybridCrypto.requireLength(psk, 32, "Handshake PSK");
        this.peerIdentity = qr.getUncompressedPublicKey();
        this.psk = psk.clone();
    }

    public synchronized byte[] respondToHandshake(byte[] initialMessage) throws GeneralSecurityException {
        return respondToHandshake(initialMessage, null);
    }

    /** The deterministic key overload is package private and used only for independent vector tests. */
    synchronized byte[] respondToHandshake(byte[] initialMessage, KeyPair testEphemeral) throws GeneralSecurityException {
        if (closed || handshakeAttempted) throw new GeneralSecurityException("Hybrid handshake is no longer available");
        handshakeAttempted = true;
        SymmetricState state = null;
        byte[] ee = null;
        byte[] se = null;
        try {
            if (initialMessage == null || initialMessage.length != HANDSHAKE_SIZE) throw new GeneralSecurityException("Invalid hybrid handshake length");
            byte[] initiatorPoint = Arrays.copyOf(initialMessage, 65);
            PublicKey initiatorEphemeral = HybridCrypto.parseP256(initiatorPoint);
            PublicKey identity = HybridCrypto.parseP256(peerIdentity);
            state = new SymmetricState();
            state.mixHash(new byte[]{1});
            state.mixHash(peerIdentity);
            state.mixKeyAndHash(psk);
            state.mixHash(initiatorPoint);
            state.mixKey(initiatorPoint);
            byte[] decrypted = state.decryptAndHash(Arrays.copyOfRange(initialMessage, 65, HANDSHAKE_SIZE));
            try { if (decrypted.length != 0) throw new GeneralSecurityException("Unexpected hybrid handshake payload"); }
            finally { HybridCrypto.wipe(decrypted); }
            KeyPair ephemeral = testEphemeral == null ? HybridCrypto.generateP256() : testEphemeral;
            byte[] responderPoint = HybridCrypto.uncompressed(ephemeral.getPublic());
            state.mixHash(responderPoint);
            state.mixKey(responderPoint);
            ee = HybridCrypto.ecdh(ephemeral, initiatorEphemeral);
            state.mixKey(ee);
            se = HybridCrypto.ecdh(ephemeral, identity);
            state.mixKey(se);
            byte[] response = new byte[HANDSHAKE_SIZE];
            System.arraycopy(responderPoint, 0, response, 0, 65);
            byte[] encrypted = state.encryptAndHash(new byte[0]);
            System.arraycopy(encrypted, 0, response, 65, encrypted.length);
            byte[] split = HybridCrypto.hkdf(new byte[0], state.chainingKey, new byte[0], 64);
            try {
                // Split's first key is initiator -> responder; second is responder -> initiator.
                readKey = Arrays.copyOf(split, 32);
                writeKey = Arrays.copyOfRange(split, 32, 64);
            } finally { HybridCrypto.wipe(split); }
            handshakeHash = state.hash.clone();
            HybridCrypto.wipe(psk);
            psk = null;
            ready = true;
            return response;
        } catch (GeneralSecurityException | RuntimeException e) {
            close();
            throw e;
        } finally {
            HybridCrypto.wipe(ee); HybridCrypto.wipe(se);
            if (state != null) state.close();
        }
    }

    public synchronized boolean isReady() { return ready && !closed; }
    public synchronized byte[] getHandshakeHash() throws GeneralSecurityException { requireReady(); return handshakeHash.clone(); }

    /** Pads to the next multiple of 32 and uses an independent, monotonically increasing write nonce. */
    public synchronized byte[] encrypt(byte[] plaintext) throws GeneralSecurityException {
        requireReady();
        if (plaintext == null || plaintext.length == 0 || plaintext.length > MAX_PLAINTEXT_SIZE || writeSequence > MAX_SEQUENCE) {
            close(); throw new GeneralSecurityException("Invalid hybrid message size or exhausted write sequence");
        }
        int paddingBytes = 32 - (plaintext.length % 32);
        byte[] padded = Arrays.copyOf(plaintext, plaintext.length + paddingBytes);
        padded[padded.length - 1] = (byte) (paddingBytes - 1);
        try {
            byte[] result = HybridCrypto.aesGcm(true, writeKey, nonce(writeSequence), new byte[0], padded);
            writeSequence++;
            return result;
        } catch (GeneralSecurityException e) { close(); throw e; }
        finally { HybridCrypto.wipe(padded); }
    }

    /** Any malformed, tampered, reordered, or replayed frame permanently closes this session. */
    public synchronized byte[] decrypt(byte[] ciphertext) throws GeneralSecurityException {
        requireReady();
        byte[] padded = null;
        try {
            if (ciphertext == null || ciphertext.length < 17 || ciphertext.length > MAX_PLAINTEXT_SIZE + 256 + 16
                    || readSequence > MAX_SEQUENCE) throw new GeneralSecurityException("Invalid hybrid encrypted frame size or exhausted read sequence");
            padded = HybridCrypto.aesGcm(false, readKey, nonce(readSequence), new byte[0], ciphertext);
            if (padded.length == 0) throw new GeneralSecurityException("Empty hybrid message padding");
            int padding = (padded[padded.length - 1] & 255) + 1;
            int messageLength = padded.length - padding;
            if (messageLength < 1 || messageLength > MAX_PLAINTEXT_SIZE) throw new GeneralSecurityException("Invalid hybrid message padding");
            readSequence++;
            return Arrays.copyOf(padded, messageLength);
        } catch (GeneralSecurityException | RuntimeException e) { close(); throw e; }
        finally { HybridCrypto.wipe(padded); }
    }

    private void requireReady() throws GeneralSecurityException {
        if (!ready || closed) throw new GeneralSecurityException("The hybrid session is not authenticated or is closed");
    }

    private static byte[] nonce(int sequence) {
        byte[] result = new byte[12];
        for (int i = 0; i < 4; i++) result[11 - i] = (byte) (sequence >>> (8 * i));
        return result;
    }

    @Override public synchronized void close() {
        closed = true; ready = false;
        HybridCrypto.wipe(psk); HybridCrypto.wipe(readKey); HybridCrypto.wipe(writeKey); HybridCrypto.wipe(handshakeHash);
        psk = null; readKey = null; writeKey = null; handshakeHash = null;
    }

    private static final class SymmetricState implements AutoCloseable {
        private byte[] chainingKey = Arrays.copyOf("Noise_KNpsk0_P256_AESGCM_SHA256".getBytes(StandardCharsets.US_ASCII), 32);
        private byte[] hash = chainingKey.clone();
        private byte[] key;
        private int sequence;

        void mixHash(byte[] input) throws GeneralSecurityException {
            byte[] bytes = new byte[hash.length + input.length];
            System.arraycopy(hash, 0, bytes, 0, hash.length);
            System.arraycopy(input, 0, bytes, hash.length, input.length);
            try { byte[] updated = HybridCrypto.sha256(bytes); HybridCrypto.wipe(hash); hash = updated; }
            finally { HybridCrypto.wipe(bytes); }
        }
        void mixKey(byte[] input) throws GeneralSecurityException {
            byte[] output = HybridCrypto.hkdf(input, chainingKey, new byte[0], 64);
            try { replaceKeys(output, 32); } finally { HybridCrypto.wipe(output); }
        }
        void mixKeyAndHash(byte[] input) throws GeneralSecurityException {
            byte[] output = HybridCrypto.hkdf(input, chainingKey, new byte[0], 96);
            try {
                byte[] temporaryHash = Arrays.copyOfRange(output, 32, 64);
                try { mixHash(temporaryHash); } finally { HybridCrypto.wipe(temporaryHash); }
                replaceKeys(output, 64);
            } finally { HybridCrypto.wipe(output); }
        }
        private void replaceKeys(byte[] output, int keyOffset) {
            HybridCrypto.wipe(chainingKey); HybridCrypto.wipe(key);
            chainingKey = Arrays.copyOf(output, 32);
            key = Arrays.copyOfRange(output, keyOffset, keyOffset + 32);
            sequence = 0;
        }
        byte[] encryptAndHash(byte[] plaintext) throws GeneralSecurityException {
            byte[] output = HybridCrypto.aesGcm(true, key, handshakeNonce(), hash, plaintext);
            mixHash(output);
            return output;
        }
        byte[] decryptAndHash(byte[] ciphertext) throws GeneralSecurityException {
            byte[] output = HybridCrypto.aesGcm(false, key, handshakeNonce(), hash, ciphertext);
            try { mixHash(ciphertext); return output; }
            catch (GeneralSecurityException e) { HybridCrypto.wipe(output); throw e; }
        }
        private byte[] handshakeNonce() {
            // caBLE's Noise convention. Each KNpsk0 message uses zero after MixKey.
            byte[] nonce = new byte[12];
            for (int i = 0; i < 4; i++) nonce[3 - i] = (byte) (sequence >>> (8 * i));
            sequence++;
            return nonce;
        }
        @Override public void close() { HybridCrypto.wipe(chainingKey); HybridCrypto.wipe(hash); HybridCrypto.wipe(key); }
    }
}
