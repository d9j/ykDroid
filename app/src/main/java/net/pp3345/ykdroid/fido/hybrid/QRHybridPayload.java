package net.pp3345.ykdroid.fido.hybrid;

import net.pp3345.ykdroid.fido.Cbor;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.util.List;
import java.util.Map;

/** Strict, bounded CTAP 2.2 FIDO:/ decimal/CBOR QR parser. Never log or persist a QR URI. */
public final class QRHybridPayload implements AutoCloseable {
    private static final int MAX_CBOR_BYTES = 4096;
    private static final int MAX_URI_CHARS = 10000;
    private final byte[] compressedPublicKey;
    private final PublicKey peerPublicKey;
    private final byte[] secret;
    private final int knownServerCount;
    private final String purpose;
    private final Long creationTime;
    private final boolean linkingSupported;
    private boolean closed;

    private QRHybridPayload(byte[] compressed, PublicKey peer, byte[] secret, int serverCount,
                            String purpose, Long creationTime, boolean linking) {
        this.compressedPublicKey = compressed.clone();
        this.peerPublicKey = peer;
        this.secret = secret.clone();
        this.knownServerCount = serverCount;
        this.purpose = purpose;
        this.creationTime = creationTime;
        this.linkingSupported = linking;
    }

    public static QRHybridPayload parse(String uri) throws IOException {
        if (uri == null || uri.length() > MAX_URI_CHARS || !uri.regionMatches(true, 0, "FIDO:/", 0, 6)) {
            throw new IOException("This is not a FIDO hybrid QR code");
        }
        byte[] decoded = decodeDigits(uri.substring(6));
        Object result = null;
        try {
            result = Cbor.decode(decoded, MAX_CBOR_BYTES, 4, 256);
            if (!(result instanceof Map)) throw new IOException("The hybrid QR payload must be a CBOR map");
            Map<?, ?> map = (Map<?, ?>) result;
            for (Object key : map.keySet()) {
                if (!(key instanceof Long) || (Long) key < 0) throw new IOException("Hybrid QR keys must be unsigned integers");
            }
            byte[] compressed = bytes(map.get(0L), 33, "QR public key");
            byte[] secret = bytes(map.get(1L), 16, "QR secret");
            Object serverCount = map.get(2L);
            if (!(serverCount instanceof Long) || (Long) serverCount < 0 || (Long) serverCount > 256) {
                throw new IOException("Invalid number of known tunnel servers");
            }
            // Old QR codes omit the hint; getAssertion remains the conservative default.
            String purpose = map.containsKey(5L) ? text(map.get(5L), "QR purpose") : "ga";
            // The QR flow is a UI hint, not a restriction on later CTAP messages.
            if (!purpose.equals("ga") && !purpose.equals("mc")) purpose = "ga";
            Long timestamp = null;
            if (map.containsKey(3L)) {
                Object value = map.get(3L);
                if (!(value instanceof Long) || (Long) value < 0) throw new IOException("Invalid hybrid QR timestamp");
                timestamp = (Long) value;
            }
            boolean linking = false;
            if (map.containsKey(4L)) {
                Object value = map.get(4L);
                if (!(value instanceof Boolean)) throw new IOException("Invalid hybrid linking hint");
                linking = (Boolean) value;
            }
            return new QRHybridPayload(compressed, HybridCrypto.parseP256(compressed), secret,
                    ((Long) serverCount).intValue(), purpose, timestamp, linking);
        } catch (GeneralSecurityException e) {
            throw new IOException("The hybrid QR public key is invalid", e);
        } finally { HybridCrypto.wipe(decoded); wipeDecoded(result); }
    }

    public synchronized byte[] getSecret() {
        if (closed) throw new IllegalStateException("The hybrid QR session is closed");
        return secret.clone();
    }
    public byte[] getCompressedPublicKey() { return compressedPublicKey.clone(); }
    public byte[] getUncompressedPublicKey() { return HybridCrypto.uncompressed(peerPublicKey); }
    public PublicKey getPeerPublicKey() { return peerPublicKey; }
    public int getKnownServerCount() { return knownServerCount; }
    public int getKnownTunnelServerCount() { return knownServerCount; }
    public String getPurpose() { return purpose; }
    public Long getCreationTimeEpochSeconds() { return creationTime; }
    public boolean isLinkingSupported() { return linkingSupported; }
    public boolean recognizesAssignedServer(int serverId) { return serverId >= 0 && serverId < knownServerCount; }

    @Override public synchronized void close() { closed = true; HybridCrypto.wipe(secret); }

    static byte[] decodeDigits(String digits) throws IOException {
        if (digits == null || digits.isEmpty() || digits.length() > MAX_URI_CHARS - 6) throw new IOException("Invalid hybrid QR decimal data");
        int remainder = digits.length() % 17;
        int remainderBytes = remainder == 0 ? 0 : chunkBytes(remainder);
        int size = digits.length() / 17 * 7 + remainderBytes;
        if (size > MAX_CBOR_BYTES) throw new IOException("The hybrid QR payload is too large");
        byte[] output = new byte[size];
        int position = 0;
        int offset = 0;
        try {
            while (position < digits.length()) {
                int width = Math.min(17, digits.length() - position);
                int bytes = chunkBytes(width);
                long value = 0;
                for (int i = 0; i < width; i++) {
                    char digit = digits.charAt(position + i);
                    if (digit < '0' || digit > '9') throw new IOException("Hybrid QR decimal data contains a non-digit");
                    value = value * 10 + (digit - '0');
                }
                if ((value >>> (bytes * 8)) != 0) throw new IOException("Hybrid QR decimal chunk overflows its byte width");
                for (int i = 0; i < bytes; i++) { output[offset++] = (byte) value; value >>>= 8; }
                position += width;
            }
            return output;
        } catch (IOException e) { HybridCrypto.wipe(output); throw e; }
    }

    static String encodeDigits(byte[] bytes) {
        StringBuilder output = new StringBuilder();
        int[] widths = {0, 3, 5, 8, 10, 13, 15, 17};
        for (int start = 0; start < bytes.length; start += 7) {
            int count = Math.min(7, bytes.length - start);
            long value = 0;
            for (int i = 0; i < count; i++) value |= (bytes[start + i] & 255L) << (8 * i);
            String chunk = Long.toString(value);
            for (int i = chunk.length(); i < widths[count]; i++) output.append('0');
            output.append(chunk);
        }
        return output.toString();
    }

    private static byte[] bytes(Object value, int length, String field) throws IOException {
        if (!(value instanceof byte[]) || ((byte[]) value).length != length) throw new IOException(field + " has an invalid length or type");
        return (byte[]) value;
    }
    private static String text(Object value, String field) throws IOException {
        if (!(value instanceof String)) throw new IOException(field + " must be a CBOR text string");
        return (String) value;
    }

    private static int chunkBytes(int width) throws IOException {
        switch (width) {
            case 3: return 1;
            case 5: return 2;
            case 8: return 3;
            case 10: return 4;
            case 13: return 5;
            case 15: return 6;
            case 17: return 7;
            default: throw new IOException("Invalid hybrid QR decimal chunk width");
        }
    }

    private static void wipeDecoded(Object value) {
        if (value instanceof byte[]) HybridCrypto.wipe((byte[]) value);
        else if (value instanceof Map) for (Object item : ((Map<?, ?>) value).values()) wipeDecoded(item);
        else if (value instanceof List) for (Object item : (List<?>) value) wipeDecoded(item);
    }
}
