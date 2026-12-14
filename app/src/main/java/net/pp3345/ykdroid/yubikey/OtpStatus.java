package net.pp3345.ykdroid.yubikey;

/** Six-byte YubiOTP status: firmware, programming sequence, little-endian slot flags. */
final class OtpStatus {
	final int major;
	final int minor;
	final int patch;
	final int programmingSequence;
	private final int flags;

	OtpStatus(final byte[] status) throws YubiKeyException {
		if (status == null || status.length != 6) {
			throw new YubiKeyException("The key returned an invalid OTP status.");
		}
		major = status[0] & 0xff;
		minor = status[1] & 0xff;
		patch = status[2] & 0xff;
		programmingSequence = status[3] & 0xff;
		flags = (status[4] & 0xff) | ((status[5] & 0xff) << 8);
	}

	void requireHmacSupport() throws YubiKeyException {
		if (major < 2 || (major == 2 && minor < 2)) {
			throw new YubiKeyException("This key's firmware does not support HMAC challenge-response configuration.");
		}
	}

	boolean isConfigured(final Slot slot) throws InvalidSlotException {
		HmacConfiguration.configurationSlot(slot);
		return (flags & (slot == Slot.CHALLENGE_HMAC_1 ? 1 : 2)) != 0;
	}

	void requireEmpty(final Slot slot) throws YubiKeyException {
		requireHmacSupport();
		if (isConfigured(slot)) {
			throw new YubiKeyException("This slot already contains a credential. Choose an empty slot on a new key.");
		}
	}

	void verifyUpdate(final OtpStatus previous, final Slot slot, final boolean nfc) throws YubiKeyException {
		boolean sequenceUpdated = programmingSequence == ((previous.programmingSequence + 1) & 0xff);
		// NFC firmware 5.0.0 through 5.4.2 can report a reset programming sequence.
		// Yubico's smart-card backend permits this case; the caller additionally verifies HMAC.
		if (nfc && programmingSequence == 0 && previous.programmingSequence > 0 &&
				major == 5 && (minor < 4 || (minor == 4 && patch < 3))) {
			sequenceUpdated = true;
		}
		if (!sequenceUpdated || !isConfigured(slot) ||
				major != previous.major || minor != previous.minor || patch != previous.patch) {
			throw new YubiKeyException("The key did not confirm that its configuration was updated.");
		}
	}
}
