package net.pp3345.ykdroid.fido.hybrid;

import org.junit.Test;

import java.security.GeneralSecurityException;
import java.util.Arrays;

import static net.pp3345.ykdroid.fido.hybrid.HybridFixtures.*;
import static org.junit.Assert.*;

public class HybridCryptoTest {
    @Test public void hkdfMatchesRfc5869TestCaseOne() throws Exception {
        byte[] input = new byte[22];
        Arrays.fill(input, (byte) 0x0b);
        assertArrayEquals(hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"),
                HybridCrypto.hkdf(input, hex("000102030405060708090a0b0c"), hex("f0f1f2f3f4f5f6f7f8f9"), 42));
    }

    @Test public void hybridDerivationsAndEncryptedAdvertMatchIndependentVectors() throws Exception {
        byte[] secret = hex(SECRET);
        byte[] plaintext = HybridCrypto.createAdvertPlaintext(hex("10111213141516171819"), hex("aabbcc"), 0);
        assertArrayEquals(hex(ADVERT_PLAIN), plaintext);
        assertArrayEquals(hex(EID_KEY), HybridCrypto.derive(secret, null, 1, 64));
        assertArrayEquals(hex(TUNNEL_ID), HybridCrypto.tunnelId(secret));
        assertArrayEquals(hex(PSK), HybridCrypto.derivePsk(secret, plaintext));
        assertArrayEquals(hex(ADVERT), HybridCrypto.encryptAdvert(secret, plaintext));
        assertArrayEquals(plaintext, HybridCrypto.decryptAdvert(secret, hex(ADVERT)));
        assertArrayEquals(hex(SECRET), secret);
    }

    @Test public void authenticatesEveryAdvertByteAndRejectsWrongSecrets() throws Exception {
        for (int i = 0; i < 20; i++) {
            byte[] changed = hex(ADVERT);
            changed[i] ^= 1;
            assertThrows(GeneralSecurityException.class, () -> HybridCrypto.decryptAdvert(hex(SECRET), changed));
        }
        assertThrows(GeneralSecurityException.class, () -> HybridCrypto.decryptAdvert(new byte[16], hex(ADVERT)));
        // Independently authenticated, but invalid flags / unassigned server IDs.
        assertThrows(GeneralSecurityException.class, () -> HybridCrypto.decryptAdvert(hex(SECRET),
                hex("0f7b0710b812cb86765d9b7b333ff1f55a089e01")));
        assertThrows(GeneralSecurityException.class, () -> HybridCrypto.decryptAdvert(hex(SECRET),
                hex("14479f66365a6c1084c1463ccb7537952fb52d22")));
    }

    @Test public void decodesAssignedAndHashedServerDomainGoldenVectors() throws Exception {
        assertEquals("cable.ua5v.com", HybridCrypto.decodeTunnelServerDomain(0));
        assertEquals("cable.auth.com", HybridCrypto.decodeTunnelServerDomain(1));
        assertEquals("cable.qz2ekwmnd332c.info", HybridCrypto.decodeTunnelServerDomain(256));
        assertEquals("cable.4a6bwmj6hiyyd.net", HybridCrypto.decodeTunnelServerDomain(257));
        assertEquals("cable.lw6vahpb5pldb.net", HybridCrypto.decodeTunnelServerDomain(65535));
        for (int invalid : new int[]{-1, 2, 255, 65536})
            assertThrows(IllegalArgumentException.class, () -> HybridCrypto.decodeTunnelServerDomain(invalid));
    }

    @Test public void rejectsBadAdvertFlagsLengthsAndReservedServerIdentifiers() {
        byte[] flag = hex(ADVERT_PLAIN);
        flag[0] = 1;
        assertThrows(IllegalArgumentException.class, () -> HybridCrypto.encryptAdvert(hex(SECRET), flag));
        assertThrows(IllegalArgumentException.class, () -> HybridCrypto.derivePsk(hex(SECRET), flag));
        for (int invalid : new int[]{-1, 2, 255, 65536})
            assertThrows(IllegalArgumentException.class, () -> HybridCrypto.createAdvertPlaintext(new byte[10], new byte[3], invalid));
        assertThrows(IllegalArgumentException.class, () -> HybridCrypto.tunnelId(new byte[15]));
        assertThrows(IllegalArgumentException.class, () -> HybridCrypto.encryptAdvert(hex(SECRET), new byte[15]));
        assertThrows(IllegalArgumentException.class, () -> HybridCrypto.decryptAdvert(hex(SECRET), new byte[19]));
    }

    @Test public void p256RejectsInvalidPointFormsAndCoordinates() throws Exception {
        assertArrayEquals(hex(IDENTITY), HybridCrypto.uncompressed(HybridCrypto.parseP256(hex(COMPRESSED))));
        assertArrayEquals(hex(IDENTITY), HybridCrypto.uncompressed(HybridCrypto.parseP256(hex(IDENTITY))));
        byte[] invalidY = hex(IDENTITY);
        invalidY[64] ^= 1;
        for (byte[] invalid : new byte[][]{new byte[33], hex("00"),
                hex("02ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"), invalidY, new byte[65]})
            assertThrows(GeneralSecurityException.class, () -> HybridCrypto.parseP256(invalid));
    }
}
