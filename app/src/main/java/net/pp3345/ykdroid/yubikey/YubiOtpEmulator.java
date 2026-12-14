package net.pp3345.ykdroid.yubikey;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.Arrays;

/**
 * Pure-Java YubiKey 5 OTP/HMAC-SHA1 emulator supporting both USB 8-byte HID Feature Reports
 * (compatible with libykpers, KeePassXC, ykman, and UsbYubiKey) and ISO 7816-4 NFC APDUs
 * (compatible with NfcYubiKey, KeePass2Android, KeePassDX, and ykman).
 */
public final class YubiOtpEmulator {
	public static final int FEATURE_REPORT_SIZE = 8;
	public static final byte[] OTP_AID = new byte[]{(byte) 0xa0, 0x00, 0x00, 0x05, 0x27, 0x20, 0x01};
	public static final int FIRMWARE_MAJOR = 5;
	public static final int FIRMWARE_MINOR = 4;
	public static final int FIRMWARE_PATCH = 3;
	public static final int DEFAULT_SERIAL = 0x01540301;

	private static final int WRITE_PAYLOAD_LENGTH = 64;
	private static final int FRAME_LENGTH = 70;
	private static final int BLOCK_PAYLOAD_SIZE = 7;
	private static final int DUMMY_REPORT = 0x8f;
	private static final int STATUS_FLAG_RESPONSE_PENDING = 0x40;
	private static final int STATUS_FLAG_WRITE = 0x80;
	private static final int INS_API_REQ = 0x01;
	private static final int INS_YK2_STATUS = 0x03;

	/** Supplies active HMAC slot state and responses from the unlocked vault. */
	public interface SlotProvider {
		boolean isConfigured(int slot);
		/** Returns 20-byte HMAC-SHA1 response, or null if unavailable/unconfigured/denied. */
		byte[] computeHmac(int slot, byte[] challenge) throws IOException;
	}

	private final SlotProvider provider;
	private final int serialNumber;
	private final byte[] writeFrame = new byte[FRAME_LENGTH];
	private byte[] responseData;
	private int responseOffset;
	private int responseSequence;

	public YubiOtpEmulator(final SlotProvider provider) {
		this(provider, DEFAULT_SERIAL);
	}

	public YubiOtpEmulator(final SlotProvider provider, final int serialNumber) {
		if (provider == null) throw new IllegalArgumentException("Slot provider is required.");
		this.provider = provider;
		this.serialNumber = serialNumber;
	}

	/** Processes one incoming 8-byte USB HID Feature Report (HID_SET_REPORT). */
	public synchronized void setFeatureReport(final byte[] report) {
		if (report == null || report.length != FEATURE_REPORT_SIZE) return;
		final int flags = report[FEATURE_REPORT_SIZE - 1] & 0xff;
		if (flags == DUMMY_REPORT) {
			reset();
			return;
		}
		if ((flags & STATUS_FLAG_WRITE) == 0) return;
		final int sequence = flags & 0x1f;
		if (sequence == 0) {
			Arrays.fill(writeFrame, (byte) 0);
			clearResponse();
		}
		if (sequence >= 10) return;
		System.arraycopy(report, 0, writeFrame, sequence * BLOCK_PAYLOAD_SIZE, BLOCK_PAYLOAD_SIZE);
		if (sequence == 9) {
			try {
				handleUsbFrame();
			} finally {
				Arrays.fill(writeFrame, (byte) 0);
			}
		}
	}

	/** Produces the next 8-byte USB HID Feature Report (HID_GET_REPORT). */
	public synchronized byte[] getFeatureReport() {
		final byte[] report = new byte[FEATURE_REPORT_SIZE];
		if (responseData != null) {
			if (responseOffset < responseData.length) {
				final int count = Math.min(BLOCK_PAYLOAD_SIZE, responseData.length - responseOffset);
				System.arraycopy(responseData, responseOffset, report, 0, count);
				report[FEATURE_REPORT_SIZE - 1] = (byte) (STATUS_FLAG_RESPONSE_PENDING | (responseSequence & 0x1f));
				responseOffset += BLOCK_PAYLOAD_SIZE;
				responseSequence++;
			} else {
				// Terminator packet: RESPONSE_PENDING with sequence 0 signals end-of-response.
				report[FEATURE_REPORT_SIZE - 1] = (byte) STATUS_FLAG_RESPONSE_PENDING;
				clearResponse();
			}
			return report;
		}
		final byte[] status = statusBytes();
		// UsbYubiKey reads status from report[1..6] and flags from report[7].
		System.arraycopy(status, 0, report, 1, status.length);
		report[0] = 0;
		report[FEATURE_REPORT_SIZE - 1] = 0;
		return report;
	}

	/** Clears any pending USB write frame or response state. */
	public synchronized void reset() {
		Arrays.fill(writeFrame, (byte) 0);
		clearResponse();
	}

	/** Returns the 6-byte YubiKey OTP status payload (major, minor, patch, pgmSeq, slotFlags LE). */
	public byte[] statusBytes() {
		int flags = 0;
		if (provider.isConfigured(1)) flags |= 0x01;
		if (provider.isConfigured(2)) flags |= 0x02;
		return new byte[]{
				(byte) FIRMWARE_MAJOR,
				(byte) FIRMWARE_MINOR,
				(byte) FIRMWARE_PATCH,
				1,
				(byte) (flags & 0xff),
				(byte) ((flags >>> 8) & 0xff)
		};
	}

	/** Handles an ISO 7816-4 APDU targeted at the selected YubiKey OTP applet (A0000005272001). */
	public byte[] processApdu(final int cla, final int ins, final int p1, final int p2, final byte[] data) {
		if ((cla & 0xf0) != 0x00) return statusWord(0x6e00);
		if (ins == INS_YK2_STATUS) {
			return appendSw(statusBytes(), 0x9000);
		}
		if (ins != INS_API_REQ) {
			return statusWord(0x6d00);
		}
		if (p1 == (Slot.DEVICE_SERIAL.getAddress() & 0xff)) {
			return appendSw(serialBytes(), 0x9000);
		}
		if (p1 == (Slot.YUBIKEY_4_CAPABILITIES.getAddress() & 0xff)) {
			return appendSw(deviceInfoBytes(), 0x9000);
		}
		if (p1 == (Slot.CHALLENGE_HMAC_1.getAddress() & 0xff) || p1 == (Slot.CHALLENGE_HMAC_2.getAddress() & 0xff)) {
			if (data == null || data.length == 0 || data.length > WRITE_PAYLOAD_LENGTH) {
				return statusWord(0x6700);
			}
			final int slot = p1 == (Slot.CHALLENGE_HMAC_1.getAddress() & 0xff) ? 1 : 2;
			byte[] hmac = null;
			try {
				hmac = provider.computeHmac(slot, data);
				if (hmac == null || hmac.length != 20) return statusWord(0x6985);
				return appendSw(hmac, 0x9000);
			} catch (IOException e) {
				return statusWord(0x6985);
			} finally {
				if (hmac != null) Arrays.fill(hmac, (byte) 0);
			}
		}
		return statusWord(0x6a86);
	}

	/** Returns the SELECT response for the YubiKey OTP AID: 6-byte status + 9000. */
	public byte[] selectResponse() {
		return appendSw(statusBytes(), 0x9000);
	}

	private void handleUsbFrame() {
		final int slot = writeFrame[WRITE_PAYLOAD_LENGTH] & 0xff;
		final int receivedCrc = (writeFrame[WRITE_PAYLOAD_LENGTH + 1] & 0xff)
				| ((writeFrame[WRITE_PAYLOAD_LENGTH + 2] & 0xff) << 8);
		final int expectedCrc = crc16(writeFrame, WRITE_PAYLOAD_LENGTH);
		if (receivedCrc != expectedCrc && receivedCrc != ((~expectedCrc) & 0xffff)) {
			clearResponse();
			return;
		}
		if (slot == (Slot.DEVICE_SERIAL.getAddress() & 0xff)) {
			prepareUsbResponse(serialBytes());
		} else if (slot == (Slot.YUBIKEY_4_CAPABILITIES.getAddress() & 0xff)) {
			prepareUsbResponse(deviceInfoBytes());
		} else if (slot == (Slot.CHALLENGE_HMAC_1.getAddress() & 0xff)
				|| slot == (Slot.CHALLENGE_HMAC_2.getAddress() & 0xff)) {
			final int slotIndex = slot == (Slot.CHALLENGE_HMAC_1.getAddress() & 0xff) ? 1 : 2;
			final byte[] challenge = Arrays.copyOf(writeFrame, WRITE_PAYLOAD_LENGTH);
			byte[] hmac = null;
			try {
				hmac = provider.computeHmac(slotIndex, challenge);
				if (hmac != null && hmac.length == 20) {
					prepareUsbResponse(hmac);
				} else {
					clearResponse();
				}
			} catch (IOException ignored) {
				clearResponse();
			} finally {
				Arrays.fill(challenge, (byte) 0);
				if (hmac != null) Arrays.fill(hmac, (byte) 0);
			}
		} else {
			clearResponse();
		}
	}

	private void prepareUsbResponse(final byte[] payload) {
		clearResponse();
		final int crc = (~crc16(payload, payload.length)) & 0xffff;
		responseData = Arrays.copyOf(payload, payload.length + 2);
		responseData[payload.length] = (byte) (crc & 0xff);
		responseData[payload.length + 1] = (byte) ((crc >>> 8) & 0xff);
		responseOffset = 0;
		responseSequence = 0;
	}

	private void clearResponse() {
		if (responseData != null) Arrays.fill(responseData, (byte) 0);
		responseData = null;
		responseOffset = 0;
		responseSequence = 0;
	}

	private byte[] serialBytes() {
		return new byte[]{
				(byte) (serialNumber >>> 24),
				(byte) (serialNumber >>> 16),
				(byte) (serialNumber >>> 8),
				(byte) serialNumber
		};
	}

	/** YubiKey 5 management TLV payload for DEVICE_INFO (slot 0x13). */
	private byte[] deviceInfoBytes() {
		final ByteArrayOutputStream tlv = new ByteArrayOutputStream();
		// 0x01: USB supported = OTP (0x01) | FIDO2 (0x0200) -> 0x0201
		writeTlv(tlv, 0x01, new byte[]{0x02, 0x01});
		// 0x02: 4-byte serial number
		writeTlv(tlv, 0x02, serialBytes());
		// 0x03: USB enabled = OTP | FIDO2
		writeTlv(tlv, 0x03, new byte[]{0x02, 0x01});
		// 0x04: Form factor = 0x01 (USB-A Keychain)
		writeTlv(tlv, 0x04, new byte[]{0x01});
		// 0x05: Firmware version 5.4.3
		writeTlv(tlv, 0x05, new byte[]{(byte) FIRMWARE_MAJOR, (byte) FIRMWARE_MINOR, (byte) FIRMWARE_PATCH});
		// 0x0d: NFC supported = OTP | FIDO2
		writeTlv(tlv, 0x0d, new byte[]{0x02, 0x01});
		// 0x0e: NFC enabled = OTP | FIDO2
		writeTlv(tlv, 0x0e, new byte[]{0x02, 0x01});
		final byte[] body = tlv.toByteArray();
		final byte[] framed = new byte[1 + body.length];
		framed[0] = (byte) body.length;
		System.arraycopy(body, 0, framed, 1, body.length);
		return framed;
	}

	private static void writeTlv(final ByteArrayOutputStream out, final int tag, final byte[] value) {
		out.write(tag);
		out.write(value.length);
		out.write(value, 0, value.length);
	}

	/** Yubico ISO-13239 CRC-16 (poly 0x8408, init 0xFFFF, valid residual 0xF0B8). */
	public static int crc16(final byte[] buffer, final int length) {
		int crc = 0xffff;
		for (int i = 0; i < length; i++) {
			crc ^= buffer[i] & 0xff;
			for (int bit = 0; bit < 8; bit++) {
				crc = (crc >>> 1) ^ ((crc & 1) != 0 ? 0x8408 : 0);
			}
		}
		return crc & 0xffff;
	}

	private static byte[] appendSw(final byte[] payload, final int sw) {
		final byte[] out = Arrays.copyOf(payload, payload.length + 2);
		out[payload.length] = (byte) ((sw >>> 8) & 0xff);
		out[payload.length + 1] = (byte) (sw & 0xff);
		return out;
	}

	private static byte[] statusWord(final int sw) {
		return new byte[]{(byte) ((sw >>> 8) & 0xff), (byte) (sw & 0xff)};
	}
}
