package net.pp3345.ykdroid;

import net.pp3345.ykdroid.backup.HmacProfile;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Decrypted recovery data lives only in this process while the vault is unlocked. */
final class VaultSession {
	private static List<HmacProfile> profiles;
	private static char[] password;
	private static long generation;

	private VaultSession() { }

	static synchronized boolean isUnlocked() { return password != null; }
	static synchronized long generation() { return generation; }

	static synchronized void unlock(final List<HmacProfile> entries, final char[] passphrase) {
		lock();
		profiles = new ArrayList<>(entries);
		password = passphrase.clone();
	}

	static synchronized List<HmacProfile> profiles() {
		return profiles == null ? new ArrayList<>() : new ArrayList<>(profiles);
	}

	static synchronized char[] password() {
		if (password == null) throw new IllegalStateException("Vault is locked");
		return password.clone();
	}

	static synchronized List<HmacProfile> copyProfiles() {
		if (profiles == null) throw new IllegalStateException("Vault is locked");
		final List<HmacProfile> copies = new ArrayList<>();
		try {
			for (HmacProfile entry : profiles) copies.add(copy(entry));
			return copies;
		} catch (RuntimeException error) {
			for (HmacProfile entry : copies) entry.destroy();
			throw error;
		}
	}

	static synchronized HmacProfile copyProfile(final String id) {
		if (profiles != null) {
			for (HmacProfile entry : profiles) if (entry.getId().equals(id)) return copy(entry);
		}
		throw new IllegalStateException("Unlock the recovery profile first");
	}

	private static HmacProfile copy(final HmacProfile entry) {
		final byte[] secret = entry.getSecret();
		try {
			return new HmacProfile(entry.getId(), entry.getLabel(), entry.getSlot(), entry.isTouchRequired(), secret, entry.getCreatedAt());
		} finally { Arrays.fill(secret, (byte) 0); }
	}

	static synchronized void lock() {
		if (password != null) Arrays.fill(password, '\0');
		if (profiles != null) for (HmacProfile entry : profiles) entry.destroy();
		password = null;
		profiles = null;
		generation++;
	}
}
