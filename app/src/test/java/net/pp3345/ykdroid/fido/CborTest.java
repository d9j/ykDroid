package net.pp3345.ykdroid.fido;

import org.junit.Test;
import java.io.IOException;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import static org.junit.Assert.*;

public class CborTest {
    @Test public void matchesIndependentRfcIntegerAndUtf8Vectors() throws Exception {
        assertArrayEquals(hex("1903e8"), Cbor.encode(1000L));
        assertArrayEquals(hex("3903e7"), Cbor.encode(-1000L));
        assertArrayEquals(hex("64f09f9880"), Cbor.encode("\ud83d\ude00"));
        assertEquals(1000L, Cbor.decode(hex("1903e8")));
        assertEquals(-1000L, Cbor.decode(hex("3903e7")));
        assertEquals("\ud83d\ude00", Cbor.decode(hex("64f09f9880")));
    }

    @Test public void usesCtapMajorTypeOrderingRatherThanRfcLengthFirstOrder() throws Exception {
        Map<Object,Object> map = new LinkedHashMap<>();
        map.put("a", 2L); map.put(-1L, 3L); map.put(24L, 1L);
        assertArrayEquals(hex("a31818012003616102"), Cbor.encode(map));
        assertEquals(Arrays.asList(24L, -1L, "a"), Arrays.asList(((Map<?,?>) Cbor.decode(Cbor.encode(map))).keySet().toArray()));
    }

    @Test public void rejectsDuplicateUnsortedNonminimalAndTrailingData() {
        for (String invalid : new String[]{"a201010102", "a202000100", "1817", "1900ff", "1a0000ffff",
                "5f40ff", "a161611800", "00ff", "c001", "fa3f800000", "61ff", "9fffff", "1bffffffffffffffff"}) {
            assertThrows(invalid, IOException.class, () -> Cbor.decode(hex(invalid)));
        }
    }

    @Test public void boundsDepthBytesAndTotalItemCount() {
        assertThrows(IOException.class, () -> Cbor.decode(hex("8181818100"), 32, 3, 100));
        assertThrows(IOException.class, () -> Cbor.decode(hex("83000102"), 32, 4, 3));
        assertThrows(IOException.class, () -> Cbor.decode(new byte[100], 99, 4, 100));
        assertThrows(IOException.class, () -> Cbor.encode(new byte[100], 99));
        assertThrows(IOException.class, () -> Cbor.decode(hex("5a7fffffff")));
    }

    @Test public void rejectsEquivalentMixedNumericKeysAndInvalidUnicodeOnEncode() {
        Map<Object,Object> map = new LinkedHashMap<>(); map.put(1, 1L); map.put(1L, 2L);
        assertThrows(IOException.class, () -> Cbor.encode(map));
        assertThrows(IOException.class, () -> Cbor.encode("\ud800"));
    }

    @Test public void lenientDecodeAcceptsUnsortedKeysAndNonminimalIntsWhileRejectingDuplicates() throws Exception {
        Map<?,?> unsorted = (Map<?,?>) Cbor.decodeLenient(hex("a202000101"), 64, 4, 16);
        assertEquals(0L, unsorted.get(2L));
        assertEquals(1L, unsorted.get(1L));
        assertEquals(23L, Cbor.decodeLenient(hex("1817"), 64, 4, 16));
        assertThrows(IOException.class, () -> Cbor.decodeLenient(hex("a201010102"), 64, 4, 16));
        assertThrows(IOException.class, () -> Cbor.decodeLenient(hex("00ff"), 64, 4, 16));
    }

    static byte[] hex(String text) {
        byte[] bytes = new byte[text.length()/2];
        for (int i=0; i<bytes.length; i++) bytes[i]=(byte) Integer.parseInt(text.substring(i*2,i*2+2),16);
        return bytes;
    }
}
