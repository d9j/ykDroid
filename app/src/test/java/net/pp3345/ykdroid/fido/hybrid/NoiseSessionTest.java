package net.pp3345.ykdroid.fido.hybrid;

import org.junit.Test;

import java.lang.reflect.Field;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Map;

import static net.pp3345.ykdroid.fido.hybrid.HybridFixtures.*;
import static org.junit.Assert.*;

public class NoiseSessionTest {
    @Test public void completeHandshakeAndBothTrafficDirectionsMatchIndependentVectors() throws Exception {
        try (QRHybridPayload qr = QRHybridPayload.parse(QR);
             NoiseSession session = new NoiseSession(qr, hex(PSK))) {
            byte[] initial = hex(INITIAL);
            assertArrayEquals(hex(REPLY), session.respondToHandshake(initial, responderKey()));
            assertArrayEquals(hex(INITIAL), initial);
            assertTrue(session.isReady());
            assertArrayEquals(hex(HASH), session.getHandshakeHash());
            assertArrayEquals(hex(PHONE_0), session.encrypt(hex("a10143010203")));
            assertArrayEquals(hex("0104"), session.decrypt(hex(CLIENT_0)));
            assertArrayEquals(hex(PHONE_1), session.encrypt(hex("0100")));
            assertArrayEquals(hex("0106a10102"), session.decrypt(hex(CLIENT_1)));
        }
    }

    @Test public void wrongPskAndWrongQrIdentityFailAndCannotBeRetried() throws Exception {
        try (QRHybridPayload qr = QRHybridPayload.parse(QR);
             NoiseSession session = new NoiseSession(qr, new byte[32])) {
            assertThrows(GeneralSecurityException.class, () -> session.respondToHandshake(hex(INITIAL)));
            assertClosed(session);
            assertThrows(GeneralSecurityException.class, () -> session.respondToHandshake(hex(INITIAL)));
        }
        Map<Object, Object> map = qrMap();
        byte[] otherIdentity = hex(COMPRESSED);
        otherIdentity[0] = 2;
        map.put(0L, otherIdentity);
        try (QRHybridPayload qr = QRHybridPayload.parse(uri(map));
             NoiseSession session = new NoiseSession(qr, hex(PSK))) {
            assertThrows(GeneralSecurityException.class, () -> session.respondToHandshake(hex(INITIAL)));
            assertClosed(session);
        }
    }

    @Test public void initialPointTagAndLengthAreStrictlyValidated() throws Exception {
        byte[] wrongTag = hex(INITIAL);
        wrongTag[80] ^= 1;
        byte[] invalidPoint = hex(INITIAL);
        invalidPoint[0] = 0;
        byte[] offCurve = hex(INITIAL);
        offCurve[64] ^= 1;
        for (byte[] invalid : new byte[][]{wrongTag, invalidPoint, offCurve, new byte[0], new byte[80], new byte[82]}) {
            try (QRHybridPayload qr = QRHybridPayload.parse(QR);
                 NoiseSession session = new NoiseSession(qr, hex(PSK))) {
                assertThrows(GeneralSecurityException.class, () -> session.respondToHandshake(invalid));
                assertClosed(session);
            }
        }
    }

    @Test public void authenticatedSessionCannotRunAnotherHandshake() throws Exception {
        try (NoiseSession session = authenticatedSession()) {
            assertThrows(GeneralSecurityException.class, () -> session.respondToHandshake(hex(INITIAL)));
            // Refused local misuse does not reset the existing traffic keys or nonce sequence.
            assertArrayEquals(hex(PHONE_0), session.encrypt(hex("a10143010203")));
        }
    }

    @Test public void replayAndOutOfOrderFramesPermanentlyCloseBothDirections() throws Exception {
        try (NoiseSession session = authenticatedSession()) {
            session.decrypt(hex(CLIENT_0));
            assertThrows(GeneralSecurityException.class, () -> session.decrypt(hex(CLIENT_0)));
            assertClosed(session);
        }
        try (NoiseSession session = authenticatedSession()) {
            assertThrows(GeneralSecurityException.class, () -> session.decrypt(hex(CLIENT_1)));
            assertClosed(session);
        }
    }

    @Test public void tamperedCiphertextAndAuthenticatedInvalidPaddingCloseSession() throws Exception {
        byte[] changed = hex(CLIENT_0);
        changed[0] ^= 1;
        byte[] badTag = hex(CLIENT_0);
        badTag[badTag.length - 1] ^= 1;
        for (byte[] invalid : new byte[][]{changed, badTag, hex(BAD_PADDING), hex(EMPTY_PADDING), new byte[16]}) {
            try (NoiseSession session = authenticatedSession()) {
                assertThrows(GeneralSecurityException.class, () -> session.decrypt(invalid));
                assertClosed(session);
            }
        }
    }

    @Test public void rejectsPreHandshakeUseAndCallerSecretsAreCopied() throws Exception {
        byte[] secret = hex(PSK);
        try (QRHybridPayload qr = QRHybridPayload.parse(QR);
             NoiseSession session = new NoiseSession(qr, secret)) {
            assertThrows(GeneralSecurityException.class, () -> session.encrypt(new byte[]{1}));
            assertThrows(GeneralSecurityException.class, () -> session.decrypt(hex(CLIENT_0)));
            Arrays.fill(secret, (byte) 0);
            qr.close();
            assertArrayEquals(hex(REPLY), session.respondToHandshake(hex(INITIAL), responderKey()));
        }
    }

    @Test public void protectsSequenceExhaustionAndWipesKeysOnClose() throws Exception {
        for (String counter : new String[]{"readSequence", "writeSequence"}) {
            try (NoiseSession session = authenticatedSession()) {
                Field field = NoiseSession.class.getDeclaredField(counter);
                field.setAccessible(true);
                field.setInt(session, 1 << 24);
                if (counter.startsWith("read")) assertThrows(GeneralSecurityException.class, () -> session.decrypt(hex(CLIENT_0)));
                else assertThrows(GeneralSecurityException.class, () -> session.encrypt(new byte[]{1}));
                assertClosed(session);
            }
        }
        NoiseSession session = authenticatedSession();
        Field read = NoiseSession.class.getDeclaredField("readKey");
        Field write = NoiseSession.class.getDeclaredField("writeKey");
        read.setAccessible(true); write.setAccessible(true);
        byte[] readBytes = (byte[]) read.get(session);
        byte[] writeBytes = (byte[]) write.get(session);
        session.close();
        session.close();
        assertArrayEquals(new byte[32], readBytes);
        assertArrayEquals(new byte[32], writeBytes);
        assertClosed(session);
    }

    @Test public void emptyOrOversizedOutgoingMessagesCloseTheSession() throws Exception {
        for (byte[] message : new byte[][]{new byte[0], new byte[NoiseSession.MAX_PLAINTEXT_SIZE + 1]}) {
            try (NoiseSession session = authenticatedSession()) {
                assertThrows(GeneralSecurityException.class, () -> session.encrypt(message));
                assertClosed(session);
            }
        }
    }

    private static void assertClosed(NoiseSession session) {
        assertFalse(session.isReady());
        assertThrows(GeneralSecurityException.class, () -> session.encrypt(new byte[]{1}));
        assertThrows(GeneralSecurityException.class, () -> session.decrypt(hex(CLIENT_0)));
        assertThrows(GeneralSecurityException.class, session::getHandshakeHash);
    }
}
