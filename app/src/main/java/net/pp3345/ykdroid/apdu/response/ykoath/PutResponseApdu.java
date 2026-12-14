package net.pp3345.ykdroid.apdu.response.ykoath;

import net.pp3345.ykdroid.YubiKey;
import net.pp3345.ykdroid.apdu.ResponseApdu;
import net.pp3345.ykdroid.yubikey.InvalidResponseException;

public class PutResponseApdu extends ResponseApdu {
	public PutResponseApdu(final byte[] response) {
		super(response);
	}

	@Override
	public boolean isSuccess() {
		return super.isSuccess() && this.response.length == YubiKey.CHALLENGE_RESPONSE_LENGTH + 2;
	}

	public byte[] getResult() throws InvalidResponseException {
		if (!this.isSuccess()) {
			throw new InvalidResponseException();
		}
		final byte[] result = new byte[YubiKey.CHALLENGE_RESPONSE_LENGTH];

		System.arraycopy(this.response, 0, result, 0, YubiKey.CHALLENGE_RESPONSE_LENGTH);

		return result;
	}
}
