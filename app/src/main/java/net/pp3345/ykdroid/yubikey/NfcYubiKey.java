package net.pp3345.ykdroid.yubikey;

import android.nfc.tech.IsoDep;

import net.pp3345.ykdroid.YubiKey;
import net.pp3345.ykdroid.apdu.command.iso.SelectFileApdu;
import net.pp3345.ykdroid.apdu.ResponseApdu;
import net.pp3345.ykdroid.apdu.command.ykoath.PutApdu;
import net.pp3345.ykdroid.apdu.response.ykoath.PutResponseApdu;

import java.io.IOException;
import java.util.Arrays;

/**
 * NFC YubiKey driver implementation.
 */
public class NfcYubiKey implements YubiKey {
	private final IsoDep tag;

	/**
	 * The scheme of the URI passed in the initial NDEF messages sent by YubiKey NEOs.
	 */
	public static final  String YUBIKEY_NEO_NDEF_SCHEME = "https";
	/**
	 * The host name of the URI passed in the initial NDEF messages sent by YubiKey NEOs.
	 */
	public static final  String YUBIKEY_NEO_NDEF_HOST   = "my.yubico.com";
	/**
	 * ISO 7816 Application ID for the challenge-response feature of YubiKeys.
	 */
	private static final byte[] CHALLENGE_AID           = new byte[]{(byte) 0xa0, 0x00, 0x00, 0x05, 0x27, 0x20, 0x01};

	/**
	 * Should only be instantiated by the {@link net.pp3345.ykdroid.ConnectionManager}.
	 *
	 * @param tag YubiKey NEOs provide the functionality of ISO-DEP (14443-4) tags.
	 */
	public NfcYubiKey(final IsoDep tag) {
		this.tag = tag;
	}

	@Override
	public boolean isSlotConfigured(final Slot slot) throws YubiKeyException {
		HmacConfiguration.configurationSlot(slot);
		try {
			final OtpStatus status = this.selectOtpStatus();
			status.requireHmacSupport();
			return status.isConfigured(slot);
		} catch (final IOException e) {
			throw new ConnectionLostException(e);
		}
	}

	@Override
	public void configureHmac(final Slot slot, final byte[] secret, final boolean touchRequired) throws YubiKeyException {
		final byte[] configuration = HmacConfiguration.build(slot, secret, touchRequired);
		// Short case-3 APDU, matching Yubico's OTP smart-card backend (no Le field).
		final byte[] command = new byte[configuration.length + 5];
		command[1] = 0x01; // INS_CONFIG.
		command[2] = HmacConfiguration.configurationSlot(slot).getAddress();
		command[4] = (byte) configuration.length;
		System.arraycopy(configuration, 0, command, 5, configuration.length);
		try {
			final OtpStatus previous = this.selectOtpStatus();
			previous.requireEmpty(slot);
			byte[] status = this.transceivePayload(command);
			// Some firmware returns only SW=9000; INS_YK2_STATUS supplies the updated state.
			if (status.length == 0) status = this.transceivePayload(new byte[]{0, 3, 0, 0, 0});
			new OtpStatus(status).verifyUpdate(previous, slot, true);
		} catch (final IOException e) {
			throw new ConnectionLostException(e);
		} finally {
			Arrays.fill(configuration, (byte) 0);
			Arrays.fill(command, (byte) 0);
		}
	}

	@Override
	public void close() {
		try {
			this.tag.close();
		} catch (final IOException ignored) {
			// Closing is best-effort cleanup, after the operation result has been delivered.
		}
	}

	private OtpStatus selectOtpStatus() throws IOException, YubiKeyException {
		if (Thread.currentThread().isInterrupted()) throw new YubiKeyException("Key operation was cancelled.");
		this.ensureConnected();
		final SelectFileApdu select = new SelectFileApdu(SelectFileApdu.SelectionControl.DF_NAME_DIRECT,
				SelectFileApdu.RecordOffset.FIRST_RECORD, CHALLENGE_AID);
		byte[] status = this.transceivePayload(select.build());
		if (status.length == 0) status = this.transceivePayload(new byte[]{0, 3, 0, 0, 0});
		return new OtpStatus(status);
	}

	private byte[] transceivePayload(final byte[] command) throws IOException, YubiKeyException {
		if (Thread.currentThread().isInterrupted()) throw new YubiKeyException("Key operation was cancelled.");
		final byte[] response = this.tag.transceive(command);
		if (!new ResponseApdu(response).isSuccess()) {
			throw new YubiKeyException("The NFC key rejected the OTP operation. Keep it against the phone and check that OTP is enabled.");
		}
		return Arrays.copyOf(response, response.length - 2);
	}

	private void ensureConnected() throws IOException {
		if (!this.tag.isConnected()) {
			this.tag.connect();
			this.tag.setTimeout(10000);
		}
	}

	@Override
	public byte[] challengeResponse(final Slot slot, final byte[] challenge) throws YubiKeyException {
		slot.ensureChallengeResponseSlot();
		final byte[] payload = HmacChallenge.prepare(challenge);
		if (Thread.currentThread().isInterrupted()) throw new YubiKeyException("Key operation was cancelled.");

		try {
			this.ensureConnected();

			final SelectFileApdu selectFileApdu = new SelectFileApdu(SelectFileApdu.SelectionControl.DF_NAME_DIRECT, SelectFileApdu.RecordOffset.FIRST_RECORD, CHALLENGE_AID);
			if (!selectFileApdu.parseResponse(this.tag.transceive(selectFileApdu.build())).isSuccess()) {
				throw new FailedOperationException();
			}

			final PutApdu         putApdu         = new PutApdu(slot, payload);
			final PutResponseApdu putResponseApdu = putApdu.parseResponse(this.tag.transceive(putApdu.build()));

			if (!putResponseApdu.isSuccess()) {
				throw new FailedOperationException();
			}

			return putResponseApdu.getResult();
		} catch (final IOException e) {
			throw new ConnectionLostException(e);
		}
	}
}
