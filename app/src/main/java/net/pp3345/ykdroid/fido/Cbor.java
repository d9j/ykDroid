package net.pp3345.ykdroid.fido;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Bounded CTAP canonical CBOR subset; no tags, floats, indefinite lengths or complex map keys. */
public final class Cbor {
    private Cbor() { }

    public static Object decode(byte[] bytes) throws IOException {
        return decode(bytes, 1024 * 1024, 8, 10000);
    }

    public static Object decode(byte[] bytes, int maxBytes, int maxDepth, int maxItems) throws IOException {
        return decode(bytes, maxBytes, maxDepth, maxItems, true);
    }

    /**
     * Bounded CBOR decoder for incoming CTAP2 client requests. Still enforces size, depth,
     * UTF-8, definite lengths, and unique map keys, but tolerates non-canonical map key order
     * and non-minimal integer widths sent by some desktop/OS CTAP2 clients.
     */
    public static Object decodeLenient(byte[] bytes, int maxBytes, int maxDepth, int maxItems) throws IOException {
        return decode(bytes, maxBytes, maxDepth, maxItems, false);
    }

    private static Object decode(byte[] bytes, int maxBytes, int maxDepth, int maxItems, boolean canonical) throws IOException {
        if (bytes == null || bytes.length > maxBytes || maxDepth < 1 || maxItems < 1) throw invalid();
        Decoder decoder = new Decoder(bytes, maxDepth, maxItems, canonical);
        Object result = decoder.read(0);
        if (decoder.offset != bytes.length) throw invalid();
        return result;
    }

    public static byte[] encode(Object value) throws IOException {
        return encode(value, 1024 * 1024);
    }

    public static byte[] encode(Object value, int maxBytes) throws IOException {
        if (maxBytes < 1 || maxBytes > 1024 * 1024) throw invalid();
        WipingOutputStream output = new WipingOutputStream(maxBytes);
        try { write(output, value, 0, maxBytes); return output.toByteArray(); }
        finally { output.wipe(); }
    }

    private static void write(ByteArrayOutputStream output, Object value, int depth, int maxBytes) throws IOException {
        if (depth > 8 || output.size() > maxBytes) throw invalid();
        if (value instanceof Byte || value instanceof Short || value instanceof Integer || value instanceof Long) {
            long number = ((Number) value).longValue();
            header(output, number >= 0 ? 0 : 1, number >= 0 ? number : -(number + 1));
        } else if (value instanceof byte[]) {
            byte[] bytes = (byte[]) value;
            if (bytes.length > maxBytes - output.size()) throw invalid();
            header(output, 2, bytes.length);
            output.write(bytes);
        } else if (value instanceof String) {
            byte[] bytes;
            try {
                ByteBuffer encoded = StandardCharsets.UTF_8.newEncoder().onMalformedInput(CodingErrorAction.REPORT)
                        .onUnmappableCharacter(CodingErrorAction.REPORT).encode(java.nio.CharBuffer.wrap((String) value));
                bytes = new byte[encoded.remaining()];
                encoded.get(bytes);
            } catch (java.nio.charset.CharacterCodingException e) { throw invalid(); }
            if (bytes.length > maxBytes - output.size()) throw invalid();
            header(output, 3, bytes.length);
            output.write(bytes);
        } else if (value instanceof List) {
            List<?> list = (List<?>) value;
            if (list.size() > 10000) throw invalid();
            header(output, 4, list.size());
            for (Object item : list) write(output, item, depth + 1, maxBytes);
        } else if (value instanceof Map) {
            Map<?, ?> map = (Map<?, ?>) value;
            if (map.size() > 10000) throw invalid();
            List<EncodedEntry> entries = new ArrayList<>();
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                if (!(entry.getKey() instanceof Number) && !(entry.getKey() instanceof String)) throw invalid();
                entries.add(new EncodedEntry(encode(entry.getKey(), Math.min(maxBytes, 1024)), entry.getValue()));
            }
            java.util.Collections.sort(entries, (left, right) -> compare(left.key, right.key));
            header(output, 5, entries.size());
            byte[] previous = null;
            for (EncodedEntry entry : entries) {
                if (previous != null && compare(previous, entry.key) >= 0) throw invalid();
                if (entry.key.length > maxBytes - output.size()) throw invalid();
                output.write(entry.key);
                write(output, entry.value, depth + 1, maxBytes);
                previous = entry.key;
            }
        } else if (value instanceof Boolean) {
            output.write((Boolean) value ? 0xf5 : 0xf4);
        } else if (value == null) {
            output.write(0xf6);
        } else throw invalid();
        if (output.size() > maxBytes) throw invalid();
    }

    private static void header(ByteArrayOutputStream output, int major, long argument) {
        if (argument < 24) output.write((major << 5) | (int) argument);
        else {
            int width = argument <= 0xff ? 1 : argument <= 0xffff ? 2 : argument <= 0xffffffffL ? 4 : 8;
            output.write((major << 5) | (width == 1 ? 24 : width == 2 ? 25 : width == 4 ? 26 : 27));
            for (int shift = (width - 1) * 8; shift >= 0; shift -= 8) output.write((int) (argument >>> shift) & 0xff);
        }
    }

    private static int compare(byte[] left, byte[] right) {
        for (int i = 0; i < Math.min(left.length, right.length); i++) {
            int difference = (left[i] & 0xff) - (right[i] & 0xff);
            if (difference != 0) return difference;
        }
        return left.length - right.length;
    }

    private static IOException invalid() { return new IOException("Invalid or unsupported canonical CBOR."); }

    private static final class EncodedEntry {
        final byte[] key;
        final Object value;
        EncodedEntry(byte[] key, Object value) { this.key = key; this.value = value; }
    }

    private static final class WipingOutputStream extends ByteArrayOutputStream {
        WipingOutputStream(int capacity) { super(capacity); }
        void wipe() { Arrays.fill(buf, (byte) 0); }
    }

    private static final class Decoder {
        final byte[] bytes;
        final int maxDepth;
        final int maxItems;
        final boolean canonical;
        int offset;
        int items;
        Decoder(byte[] bytes, int maxDepth, int maxItems, boolean canonical) {
            this.bytes = bytes; this.maxDepth = maxDepth; this.maxItems = maxItems; this.canonical = canonical;
        }
        Object read(int depth) throws IOException {
            if (++items > maxItems || offset >= bytes.length) throw invalid();
            int initial = bytes[offset++] & 0xff;
            int major = initial >>> 5;
            int additional = initial & 31;
            if (major == 7) {
                if (additional == 20) return false;
                if (additional == 21) return true;
                if (additional == 22) return null;
                throw invalid();
            }
            if (major > 5) throw invalid();
            long argument = argument(additional);
            if (major == 0) return argument;
            if (major == 1) return -1 - argument;
            if (argument > bytes.length || argument > Integer.MAX_VALUE) throw invalid();
            int length = (int) argument;
            if (major == 2 || major == 3) {
                if (length > bytes.length - offset) throw invalid();
                byte[] content = Arrays.copyOfRange(bytes, offset, offset + length);
                offset += length;
                if (major == 2) return content;
                try {
                    return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                            .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(content)).toString();
                } catch (java.nio.charset.CharacterCodingException e) { throw invalid(); }
            }
            if (depth >= maxDepth || length > maxItems - items) throw invalid();
            if (major == 4) {
                List<Object> list = new ArrayList<>();
                for (int i = 0; i < length; i++) list.add(read(depth + 1));
                return list;
            }
            Map<Object, Object> map = new LinkedHashMap<>();
            byte[] previous = null;
            for (int i = 0; i < length; i++) {
                int start = offset;
                Object key = read(depth + 1);
                if (!(key instanceof Long) && !(key instanceof String)) throw invalid();
                if (canonical) {
                    byte[] encodedKey = Arrays.copyOfRange(bytes, start, offset);
                    if (previous != null && compare(previous, encodedKey) >= 0) throw invalid();
                    previous = encodedKey;
                } else if (map.containsKey(key)) {
                    throw invalid();
                }
                Object value = read(depth + 1);
                map.put(key, value);
            }
            return map;
        }
        long argument(int additional) throws IOException {
            if (additional < 24) return additional;
            int width = additional == 24 ? 1 : additional == 25 ? 2 : additional == 26 ? 4 : additional == 27 ? 8 : 0;
            if (width == 0 || width > bytes.length - offset) throw invalid();
            if (width == 8 && (bytes[offset] & 0x80) != 0) throw invalid();
            long value = 0;
            for (int i = 0; i < width; i++) value = (value << 8) | (bytes[offset++] & 0xff);
            if (canonical && ((width == 1 && value < 24) || (width == 2 && value <= 0xff) ||
                    (width == 4 && value <= 0xffff) || (width == 8 && value <= 0xffffffffL))) throw invalid();
            return value;
        }
    }
}
