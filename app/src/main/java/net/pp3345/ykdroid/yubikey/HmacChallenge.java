package net.pp3345.ykdroid.yubikey;

import net.pp3345.ykdroid.YubiKey;

import java.util.Arrays;

/** Validates and pads challenges for the YubiKey OTP application's HMAC command. */
public final class HmacChallenge {
	private HmacChallenge() {
	}

	public static boolean isValid(final byte[] challenge) {
		return challenge != null && challenge.length > 0 && challenge.length <= YubiKey.MAX_CHALLENGE_LENGTH;
	}

	public static byte[] prepare(final byte[] challenge) throws InvalidChallengeException {
		if (!isValid(challenge)) {
			throw new InvalidChallengeException();
		}

		final byte[] payload = Arrays.copyOf(challenge, YubiKey.MAX_CHALLENGE_LENGTH);
		// Variable-length slots strip padding using the last byte as a delimiter.
		// Preserve trailing zeroes by choosing a different padding byte.
		if (challenge[challenge.length - 1] == 0) {
			Arrays.fill(payload, challenge.length, payload.length, (byte) 1);
		}
		return payload;
	}
}
