package net.pp3345.ykdroid.yubikey;

/**
 * OTP configuration wire format used by both USB and NFC.
 * Protocol reference: https://github.com/Yubico/yubikey-manager/blob/main/yubikit/yubiotp.py
 */
final class HmacConfiguration {
	static final int SECRET_LENGTH = 20;
	private static final int CONFIG_SIZE = 52;

	private HmacConfiguration() {
	}

	static void validate(final Slot slot, final byte[] secret) throws YubiKeyException {
		if (slot == null) throw new InvalidSlotException();
		slot.ensureChallengeResponseSlot();
		if (secret == null || secret.length != SECRET_LENGTH) {
			throw new YubiKeyException("The HMAC secret must contain exactly 20 bytes.");
		}
	}

	static Slot configurationSlot(final Slot slot) throws InvalidSlotException {
		if (slot == null) throw new InvalidSlotException();
		slot.ensureChallengeResponseSlot();
		return slot == Slot.CHALLENGE_HMAC_1 ? Slot.CONFIG_1 : Slot.CONFIG_2;
	}

	static byte[] build(final Slot slot, final byte[] secret, final boolean touchRequired) throws YubiKeyException {
		validate(slot, secret);
		// Six trailing bytes are the current access code (none for a new, empty slot).
		final byte[] config = new byte[CONFIG_SIZE + 6];
		System.arraycopy(secret, 0, config, 22, 16);
		System.arraycopy(secret, 16, config, 16, 4);
		config[45] = 0x04; // SERIAL_API_VISIBLE, supported since firmware 2.0.
		config[46] = 0x40; // CHAL_RESP.
		config[47] = (byte) (0x22 | 0x04 | (touchRequired ? 0x08 : 0)); // HMAC, LT64, touch.
		int crc = 0xffff;
		for (int i = 0; i < CONFIG_SIZE - 2; i++) {
			crc ^= config[i] & 0xff;
			for (int bit = 0; bit < 8; bit++) {
				crc = (crc >>> 1) ^ ((crc & 1) != 0 ? 0x8408 : 0);
			}
		}
		crc = (~crc) & 0xffff;
		config[50] = (byte) crc;
		config[51] = (byte) (crc >>> 8);
		return config;
	}
}
