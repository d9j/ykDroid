package net.pp3345.ykdroid.yubikey;

import net.pp3345.ykdroid.YubiKey;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/** Configures a replacement key and checks that it uses the backed-up HMAC secret. */
public final class HmacKeyProvisioner {
	private HmacKeyProvisioner() {
	}

	public static void configureAndVerify(final YubiKey key, final Slot slot, final byte[] secret,
			final boolean touchRequired) throws YubiKeyException {
		HmacConfiguration.validate(slot, secret);
		key.configureHmac(slot, secret, touchRequired);
		if (!verify(key, slot, secret)) {
			throw new YubiKeyException("The key was programmed but its HMAC verification failed. Keep your backup and verify the key again.");
		}
	}

	public static boolean verify(final YubiKey key, final Slot slot, final byte[] secret) throws YubiKeyException {
		HmacConfiguration.validate(slot, secret);
		// LT64 uses the final wire byte as padding: a full 64-byte message would lose a byte.
		// https://docs.yubico.com/yesdk/yubikey-api/Yubico.YubiKey.Otp.Operations.ConfigureChallengeResponse.html
		// Verify two legal variable-length messages, including the configuration flag.
		return verifyChallenge(key, slot, secret, YubiKey.MAX_CHALLENGE_LENGTH - 1) &&
				verifyChallenge(key, slot, secret, 32);
	}

	private static boolean verifyChallenge(final YubiKey key, final Slot slot, final byte[] secret,
			final int length) throws YubiKeyException {
		final byte[] challenge = new byte[length];
		new SecureRandom().nextBytes(challenge);
		byte[] expected = null;
		byte[] actual = null;
		try {
			final Mac hmac = Mac.getInstance("HmacSHA1");
			hmac.init(new SecretKeySpec(secret, "HmacSHA1"));
			expected = hmac.doFinal(challenge);
			actual = key.challengeResponse(slot, challenge);
			return actual != null && actual.length == YubiKey.CHALLENGE_RESPONSE_LENGTH &&
					MessageDigest.isEqual(expected, actual);
		} catch (final GeneralSecurityException e) {
			throw new YubiKeyException(e);
		} finally {
			Arrays.fill(challenge, (byte) 0);
			if (expected != null) Arrays.fill(expected, (byte) 0);
			if (actual != null) Arrays.fill(actual, (byte) 0);
		}
	}
}
