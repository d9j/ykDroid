package net.pp3345.ykdroid;

import android.content.Context;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/** Records only the fingerprint of ciphertext successfully saved by the document picker. */
final class BackupExportState {
	private static final String PREFS = "backup_exports";
	private static final String EXPORTED = "exported_ciphertext";
	private BackupExportState() { }

	static boolean wasExported(Context context, byte[] encrypted) {
		return digest(encrypted).equals(context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(EXPORTED, ""));
	}
	static void markExported(Context context, byte[] encrypted) {
		context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putString(EXPORTED, digest(encrypted)).apply();
	}
	private static String digest(byte[] bytes) {
		try {
			final byte[] hash = MessageDigest.getInstance("SHA-256").digest(bytes);
			final StringBuilder result = new StringBuilder();
			for (byte b : hash) result.append(String.format(java.util.Locale.ROOT, "%02x", b & 0xff));
			return result.toString();
		} catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
	}
}
