package net.pp3345.ykdroid;

import net.pp3345.ykdroid.backup.HmacProfile;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.Assert.*;

public class VaultSessionTest {
    private final List<HmacProfile> operationCopies = new ArrayList<>();

    @Before
    public void startLocked() { VaultSession.lock(); }

    @After
    public void eraseTestSession() {
        VaultSession.lock();
        for (HmacProfile profile : operationCopies) profile.destroy();
    }

    @Test
    public void unlockCopiesPasswordAndPasswordAccessReturnsIndependentCopies() {
        char[] password = "long recovery passphrase".toCharArray();
        char[] expected = password.clone();
        VaultSession.unlock(Collections.singletonList(profile("main")), password);
        Arrays.fill(password, '\0');
        assertTrue(VaultSession.isUnlocked());
        char[] firstCopy = VaultSession.password();
        assertArrayEquals(expected, firstCopy);
        Arrays.fill(firstCopy, '\0');
        assertArrayEquals(expected, VaultSession.password());
        VaultSession.lock();
        assertArrayEquals(new char[password.length], password);
        Arrays.fill(expected, '\0');
    }

    @Test
    public void lockDestroysOwnedProfilesAndAdvancesGeneration() {
        HmacProfile profile = profile("main");
        VaultSession.unlock(Collections.singletonList(profile), "long recovery passphrase".toCharArray());
        long unlockedGeneration = VaultSession.generation();
        VaultSession.lock();
        assertFalse(VaultSession.isUnlocked());
        assertEquals(unlockedGeneration + 1, VaultSession.generation());
        assertTrue(VaultSession.profiles().isEmpty());
        assertThrows(IllegalStateException.class, profile::getSecret);
        VaultSession.lock();
        assertEquals(unlockedGeneration + 2, VaultSession.generation());
    }

    @Test
    public void operationProfileCopiesRemainIndependentWhenVaultLocks() {
        HmacProfile stored = profile("main");
        VaultSession.unlock(Collections.singletonList(stored), "long recovery passphrase".toCharArray());
        HmacProfile copy = VaultSession.copyProfile("main");
        operationCopies.add(copy);
        assertNotSame(stored, copy);
        assertEquals(stored.getId(), copy.getId());
        assertEquals(stored.getLabel(), copy.getLabel());
        assertEquals(stored.getSlot(), copy.getSlot());
        assertEquals(stored.isTouchRequired(), copy.isTouchRequired());
        assertEquals(stored.getCreatedAt(), copy.getCreatedAt());
        byte[] expected = stored.getSecret();
        VaultSession.lock();
        assertThrows(IllegalStateException.class, stored::getSecret);
        assertArrayEquals(expected, copy.getSecret());
        Arrays.fill(expected, (byte) 0);
    }

    @Test
    public void allProfileCopiesCanBeDestroyedWithoutAffectingUnlockedVault() {
        HmacProfile stored = profile("main");
        VaultSession.unlock(Collections.singletonList(stored), "long recovery passphrase".toCharArray());
        List<HmacProfile> copies = VaultSession.copyProfiles();
        operationCopies.addAll(copies);
        assertEquals(1, copies.size());
        copies.get(0).destroy();
        assertEquals(42, stored.getSecret()[0]);
        assertEquals(1, VaultSession.profiles().size());
        assertTrue(VaultSession.isUnlocked());
    }

    @Test
    public void profileSnapshotsAndCallerListsDoNotExposeBackingList() {
        HmacProfile first = profile("first");
        HmacProfile second = profile("second");
        List<HmacProfile> entries = new ArrayList<>(Arrays.asList(first, second));
        VaultSession.unlock(entries, "long recovery passphrase".toCharArray());
        entries.clear();
        assertEquals(2, VaultSession.profiles().size());
        List<HmacProfile> snapshot = VaultSession.profiles();
        snapshot.clear();
        assertEquals(2, VaultSession.profiles().size());
        assertEquals("first", VaultSession.profiles().get(0).getId());
        assertEquals("second", VaultSession.profiles().get(1).getId());
    }

    @Test
    public void missingIdsAndLockedSecretAccessFail() {
        assertThrows(IllegalStateException.class, VaultSession::password);
        assertThrows(IllegalStateException.class, VaultSession::copyProfiles);
        assertThrows(IllegalStateException.class, () -> VaultSession.copyProfile("missing"));
        VaultSession.unlock(Collections.singletonList(profile("main")), "long recovery passphrase".toCharArray());
        assertThrows(IllegalStateException.class, () -> VaultSession.copyProfile("missing"));
        assertThrows(IllegalStateException.class, () -> VaultSession.copyProfile(null));
        VaultSession.lock();
        assertThrows(IllegalStateException.class, () -> VaultSession.copyProfile("main"));
    }

    @Test
    public void unlockingAnotherVaultErasesPreviousSessionProfiles() {
        HmacProfile previous = profile("previous");
        HmacProfile replacement = profile("replacement");
        VaultSession.unlock(Collections.singletonList(previous), "previous recovery password".toCharArray());
        long previousGeneration = VaultSession.generation();
        VaultSession.unlock(Collections.singletonList(replacement), "replacement recovery password".toCharArray());
        assertEquals(previousGeneration + 1, VaultSession.generation());
        assertThrows(IllegalStateException.class, previous::getSecret);
        assertEquals("replacement", VaultSession.profiles().get(0).getId());
        assertEquals(42, replacement.getSecret()[0]);
    }

    private static HmacProfile profile(String id) {
        byte[] secret = new byte[20];
        secret[0] = 42;
        try {
            return new HmacProfile(id, id + " key", 2, true, secret, 123456789);
        } finally {
            Arrays.fill(secret, (byte) 0);
        }
    }
}
