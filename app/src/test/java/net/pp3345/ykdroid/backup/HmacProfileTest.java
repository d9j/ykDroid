package net.pp3345.ykdroid.backup;

import org.junit.Test;

import java.util.Arrays;

import static org.junit.Assert.*;

public class HmacProfileTest {
    @Test
    public void preservesMetadataAndDefensivelyCopiesTheSecret() {
        byte[] secret = new byte[20];
        secret[0] = 42;
        HmacProfile profile = new HmacProfile("profile-one", "Backup key", 2, true, secret, 1234);
        secret[0] = 0;
        byte[] copy = profile.getSecret();
        assertEquals(42, copy[0]);
        copy[0] = 0;
        assertEquals(42, profile.getSecret()[0]);
        assertEquals("profile-one", profile.getId());
        assertEquals("Backup key", profile.getLabel());
        assertEquals(2, profile.getSlot());
        assertTrue(profile.isTouchRequired());
        assertEquals(1234, profile.getCreatedAt());
    }

    @Test
    public void generationUsesFreshSecretsAndIdentifiers() {
        HmacProfile first = HmacProfile.generate("  Main key  ", 1, false);
        HmacProfile second = HmacProfile.generate("Main key", 1, false);
        try {
            assertEquals("Main key", first.getLabel());
            assertNotEquals(first.getId(), second.getId());
            assertEquals(20, first.getSecret().length);
            assertFalse(Arrays.equals(first.getSecret(), second.getSecret()));
            assertTrue(first.getCreatedAt() > 0);
        } finally {
            first.destroy();
            second.destroy();
        }
    }

    @Test
    public void destroyingAProfileLocksItsSecretAndRetainsMetadata() {
        HmacProfile profile = HmacProfile.generate("Key", 1, false);
        profile.destroy();
        profile.destroy();
        assertEquals("Key", profile.getLabel());
        assertThrows(IllegalStateException.class, profile::getSecret);
    }

    @Test
    public void rejectsInvalidSlotsSecretLengthsAndTime() {
        for (int slot : new int[]{-1, 0, 3, 255}) {
            assertThrows(IllegalArgumentException.class,
                    () -> new HmacProfile("id", "Key", slot, false, new byte[20], 1));
        }
        for (byte[] secret : new byte[][]{null, new byte[0], new byte[19], new byte[21]}) {
            assertThrows(IllegalArgumentException.class,
                    () -> new HmacProfile("id", "Key", 1, false, secret, 1));
        }
        assertThrows(IllegalArgumentException.class,
                () -> new HmacProfile("id", "Key", 1, false, new byte[20], -1));
    }

    @Test
    public void boundsLabelsAndRejectsMalformedUnicode() {
        for (String label : new String[]{null, "", "   ", "key\nname", "\uD800", repeat('x', 129)}) {
            assertThrows(IllegalArgumentException.class,
                    () -> new HmacProfile("id", label, 1, false, new byte[20], 1));
        }
        for (String id : new String[]{"", "\u0000", repeat('x', 129), repeat('\u00E9', 65)}) {
            assertThrows(IllegalArgumentException.class,
                    () -> new HmacProfile(id, "Key", 1, false, new byte[20], 1));
        }
        assertEquals(128, new HmacProfile("id", repeat('\u4E2D', 128), 1, false,
                new byte[20], 1).getLabel().length());
    }

    private static String repeat(char c, int count) {
        char[] characters = new char[count];
        Arrays.fill(characters, c);
        return new String(characters);
    }
}
