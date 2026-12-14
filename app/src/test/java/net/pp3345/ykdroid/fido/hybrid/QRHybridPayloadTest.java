package net.pp3345.ykdroid.fido.hybrid;

import org.junit.Test;

import java.io.IOException;
import java.util.Arrays;
import java.util.Collections;
import java.util.Map;

import static net.pp3345.ykdroid.fido.hybrid.HybridFixtures.*;
import static org.junit.Assert.*;

public class QRHybridPayloadTest {
    @Test public void parsesIndependentDecimalCborFixture() throws Exception {
        assertArrayEquals(hex(CBOR), QRHybridPayload.decodeDigits(QR.substring(6)));
        try (QRHybridPayload qr = QRHybridPayload.parse(QR)) {
            assertArrayEquals(hex(COMPRESSED), qr.getCompressedPublicKey());
            assertArrayEquals(hex(IDENTITY), qr.getUncompressedPublicKey());
            assertArrayEquals(hex(SECRET), qr.getSecret());
            assertEquals(2, qr.getKnownTunnelServerCount());
            assertEquals("ga", qr.getPurpose());
            assertEquals(Long.valueOf(1700000000), qr.getCreationTimeEpochSeconds());
            assertFalse(qr.isLinkingSupported());
            assertTrue(qr.recognizesAssignedServer(0));
            assertTrue(qr.recognizesAssignedServer(1));
            assertFalse(qr.recognizesAssignedServer(2));
        }
    }

    @Test public void decimalRemainderWidthsMatchIndependentVectors() throws Exception {
        String[] vectors = {"001", "00513", "00197121", "0067305985", "0021542142465",
                "006618611909121", "01976943448883713", "01976943448883713008"};
        for (int length = 1; length <= vectors.length; length++) {
            byte[] data = new byte[length];
            for (int i = 0; i < length; i++) data[i] = (byte) (i + 1);
            assertArrayEquals(data, QRHybridPayload.decodeDigits(vectors[length - 1]));
            assertEquals(vectors[length - 1], QRHybridPayload.encodeDigits(data));
        }
    }

    @Test public void rejectsDecimalOverflowInvalidWidthAndNonAsciiDigits() {
        for (String invalid : new String[]{"", "1", "01", "0000", "000000", "0000000", "000000000",
                "00000000000", "000000000000", "00000000000000", "0000000000000000", "256", "65536",
                "16777216", "4294967296", "1099511627776", "281474976710656", "72057594037927936",
                "+01", " 01", "0.1", "\uff10\uff10\uff11", "0000000000000000001"}) {
            assertThrows("Invalid decimal: " + invalid, IOException.class, () -> QRHybridPayload.decodeDigits(invalid));
        }
    }

    @Test public void acceptsHintDefaultsUnknownUnsignedKeysAndCaseInsensitivePrefix() throws Exception {
        Map<Object, Object> map = qrMap();
        map.remove(5L);
        map.put(65535L, Collections.singletonList(new byte[]{1, 2, 3}));
        try (QRHybridPayload qr = QRHybridPayload.parse(uri(map).replace("FIDO:/", "fido:/"))) {
            assertEquals("ga", qr.getPurpose());
            assertNull(qr.getCreationTimeEpochSeconds());
        }
        map.put(4L, true);
        map.put(5L, "mc");
        try (QRHybridPayload qr = QRHybridPayload.parse(uri(map))) {
            assertEquals("mc", qr.getPurpose());
            assertTrue(qr.isLinkingSupported());
        }
        map.put(5L, "future-flow");
        try (QRHybridPayload qr = QRHybridPayload.parse(uri(map))) { assertEquals("ga", qr.getPurpose()); }
    }

    @Test public void rejectsMissingInvalidOrUnsupportedFields() throws Exception {
        for (long key : new long[]{0, 1, 2}) {
            Map<Object, Object> map = qrMap();
            map.remove(key);
            assertThrows(IOException.class, () -> QRHybridPayload.parse(uri(map)));
        }
        Object[][] invalid = {{0L, new byte[33]}, {0L, hex("02ffffffff00000001000000000000000000000000ffffffffffffffffffffffff")},
                {1L, new byte[15]}, {1L, "secret"}, {2L, -1L}, {2L, 257L}, {2L, true},
                {3L, -1L}, {3L, "today"}, {4L, 1L}, {5L, 0L}};
        for (Object[] field : invalid) {
            Map<Object, Object> map = qrMap();
            map.put(field[0], field[1]);
            assertThrows("Field " + field[0], IOException.class, () -> QRHybridPayload.parse(uri(map)));
        }
        Map<Object, Object> textKey = qrMap();
        textKey.put("unknown", 1L);
        assertThrows(IOException.class, () -> QRHybridPayload.parse(uri(textKey)));
    }

    @Test public void rejectsNoncanonicalDuplicateTrailingAndOversizedCbor() {
        for (byte[] invalid : new byte[][]{hex("a200000000"), hex("a202000100"), hex("a1180000"),
                hex("a000"), hex("80"), new byte[4097]}) {
            assertThrows(IOException.class, () -> QRHybridPayload.parse("FIDO:/" + QRHybridPayload.encodeDigits(invalid)));
        }
        assertThrows(IOException.class, () -> QRHybridPayload.parse("https://example.com/"));
        assertThrows(IOException.class, () -> QRHybridPayload.parse(null));
    }

    @Test public void getterCopiesAndCloseInvalidateTheSecret() throws Exception {
        QRHybridPayload qr = QRHybridPayload.parse(QR);
        byte[] first = qr.getSecret();
        Arrays.fill(first, (byte) 0);
        assertArrayEquals(hex(SECRET), qr.getSecret());
        byte[] point = qr.getCompressedPublicKey();
        point[0] = 0;
        assertArrayEquals(hex(COMPRESSED), qr.getCompressedPublicKey());
        qr.close();
        qr.close();
        assertThrows(IllegalStateException.class, qr::getSecret);
    }
}
