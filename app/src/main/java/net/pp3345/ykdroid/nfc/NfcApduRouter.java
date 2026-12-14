package net.pp3345.ykdroid.nfc;

import net.pp3345.ykdroid.fido.CtapAuthenticator;
import net.pp3345.ykdroid.yubikey.YubiOtpEmulator;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Pure-Java ISO 7816-4 APDU router for Android NFC Host Card Emulation.
 * Implements both FIDO2/CTAP2 over NFC (AID A0000006472F0001, CTAP 2.1 §11.3)
 * and YubiKey OTP/HMAC-SHA1 over NFC (AID A0000005272001), including short and
 * extended APDUs, command chaining (CLA 0x90), and response chaining (61xx / GET RESPONSE).
 */
public final class NfcApduRouter {
	public static final byte[] FIDO_AID = new byte[]{
			(byte) 0xa0, 0x00, 0x00, 0x06, 0x47, 0x2f, 0x00, 0x01
	};
	private static final byte[] FIDO_SELECT_VERSION = "FIDO_2_0".getBytes(StandardCharsets.US_ASCII);
	private static final int APP_NONE = 0;
	private static final int APP_FIDO = 1;
	private static final int APP_OTP = 2;
	private static final int MAX_SHORT_RESPONSE = 255;

	public interface FidoHandler {
		/** Executes a complete CTAP2 command (command byte + optional CBOR) and returns status + payload. */
		byte[] handleCtap(byte[] command);
	}

	private final FidoHandler fidoHandler;
	private final YubiOtpEmulator otpEmulator;
	private int selectedApp = APP_NONE;
	private ByteArrayOutputStream chainedCommand;
	private byte[] pendingResponse;
	private int pendingOffset;

	public NfcApduRouter(final FidoHandler fidoHandler, final YubiOtpEmulator otpEmulator) {
		if (fidoHandler == null || otpEmulator == null) {
			throw new IllegalArgumentException("FIDO handler and OTP emulator are required.");
		}
		this.fidoHandler = fidoHandler;
		this.otpEmulator = otpEmulator;
	}

	/** Processes one raw ISO 7816-4 command APDU and returns the complete response APDU. */
	public synchronized byte[] process(final byte[] apdu) {
		if (apdu == null || apdu.length < 4) return sw(0x6700);
		final int cla = apdu[0] & 0xff;
		final int ins = apdu[1] & 0xff;
		final int p1 = apdu[2] & 0xff;
		final int p2 = apdu[3] & 0xff;

		final ParsedApdu parsed = parse(apdu);
		if (parsed == null) return sw(0x6700);

		// ISO 7816-4 SELECT by DF name (AID).
		if (cla == 0x00 && ins == 0xa4 && p1 == 0x04) {
			clearBuffers();
			if (Arrays.equals(parsed.data, FIDO_AID)) {
				selectedApp = APP_FIDO;
				return frameResponse(FIDO_SELECT_VERSION, parsed.extended, parsed.le);
			}
			if (Arrays.equals(parsed.data, YubiOtpEmulator.OTP_AID)) {
				selectedApp = APP_OTP;
				return otpEmulator.selectResponse();
			}
			selectedApp = APP_NONE;
			return sw(0x6a82);
		}

		// ISO 7816-4 GET RESPONSE (00 C0) or CTAP 2.1 NFCCTAP_GETRESPONSE (80 11).
		if ((cla == 0x00 && ins == 0xc0 && p1 == 0x00 && p2 == 0x00)
				|| (cla == 0x80 && ins == 0x11 && p1 == 0x00 && p2 == 0x00)) {
			if (pendingResponse == null || pendingOffset >= pendingResponse.length) {
				clearPendingResponse();
				return sw(0x6985);
			}
			return nextResponseChunk(parsed.extended, parsed.le);
		}

		if (selectedApp == APP_FIDO) {
			return handleFido(cla, ins, p1, p2, parsed);
		}
		if (selectedApp == APP_OTP) {
			clearPendingResponse();
			return otpEmulator.processApdu(cla, ins, p1, p2, parsed.data);
		}
		return sw(0x6985);
	}

	/** Resets applet selection and wipes all buffered APDU payloads (call on NFC deactivation). */
	public synchronized void reset() {
		selectedApp = APP_NONE;
		clearBuffers();
	}

	private byte[] handleFido(final int cla, final int ins, final int p1, final int p2, final ParsedApdu parsed) {
		final boolean chained = (cla & 0x10) != 0;
		final int baseCla = cla & 0xef;
		if (baseCla != 0x80) return sw(0x6e00);
		if (ins != 0x10) return sw(0x6d00);
		// P1=0x00 (CTAP 2.0) or P1=0x80 (CTAP 2.1 NFCCTAP_GETRESPONSE capable), P2=0x00.
		if ((p1 != 0x00 && p1 != 0x80) || p2 != 0x00) return sw(0x6a86);

		clearPendingResponse();
		if (chained) {
			if (chainedCommand == null) chainedCommand = new ByteArrayOutputStream();
			if (chainedCommand.size() + parsed.data.length > CtapAuthenticator.MAX_MESSAGE_SIZE) {
				clearChainedCommand();
				return sw(0x6700);
			}
			chainedCommand.write(parsed.data, 0, parsed.data.length);
			return sw(0x9000);
		}

		final byte[] command;
		if (chainedCommand != null) {
			if (chainedCommand.size() + parsed.data.length > CtapAuthenticator.MAX_MESSAGE_SIZE) {
				clearChainedCommand();
				return sw(0x6700);
			}
			chainedCommand.write(parsed.data, 0, parsed.data.length);
			command = chainedCommand.toByteArray();
			clearChainedCommand();
		} else {
			command = parsed.data.clone();
		}

		byte[] response = null;
		try {
			if (command.length == 0) return sw(0x6700);
			response = fidoHandler.handleCtap(command);
			if (response == null || response.length == 0) return sw(0x6f00);
			return frameResponse(response, parsed.extended, parsed.le);
		} finally {
			Arrays.fill(command, (byte) 0);
			if (response != null) Arrays.fill(response, (byte) 0);
		}
	}

	private byte[] frameResponse(final byte[] payload, final boolean extended, final int le) {
		clearPendingResponse();
		final int maxChunk = maxChunkSize(extended, le);
		if (payload.length <= maxChunk) {
			return appendSw(payload, 0, payload.length, 0x9000);
		}
		pendingResponse = payload.clone();
		pendingOffset = maxChunk;
		final int remaining = pendingResponse.length - pendingOffset;
		final int sw2 = Math.min(remaining, 0xff);
		return appendSw(pendingResponse, 0, maxChunk, 0x6100 | sw2);
	}

	private byte[] nextResponseChunk(final boolean extended, final int le) {
		final int maxChunk = maxChunkSize(extended, le);
		final int remaining = pendingResponse.length - pendingOffset;
		final int count = Math.min(maxChunk, remaining);
		final int start = pendingOffset;
		pendingOffset += count;
		final int after = pendingResponse.length - pendingOffset;
		if (after == 0) {
			final byte[] chunk = appendSw(pendingResponse, start, count, 0x9000);
			clearPendingResponse();
			return chunk;
		}
		return appendSw(pendingResponse, start, count, 0x6100 | Math.min(after, 0xff));
	}

	private static int maxChunkSize(final boolean extended, final int le) {
		if (extended) {
			return le > 0 ? Math.min(le, 65536) : 65536;
		}
		if (le > 0) return Math.min(le, MAX_SHORT_RESPONSE);
		return MAX_SHORT_RESPONSE;
	}

	private void clearBuffers() {
		clearChainedCommand();
		clearPendingResponse();
	}

	private void clearChainedCommand() {
		if (chainedCommand != null) {
			chainedCommand.reset();
			chainedCommand = null;
		}
	}

	private void clearPendingResponse() {
		if (pendingResponse != null) Arrays.fill(pendingResponse, (byte) 0);
		pendingResponse = null;
		pendingOffset = 0;
	}

	private static final class ParsedApdu {
		final byte[] data;
		final int le;
		final boolean extended;

		ParsedApdu(final byte[] data, final int le, final boolean extended) {
			this.data = data;
			this.le = le;
			this.extended = extended;
		}
	}

	private static ParsedApdu parse(final byte[] apdu) {
		final int len = apdu.length;
		if (len == 4) {
			return new ParsedApdu(new byte[0], 0, false);
		}
		if (len == 5) {
			final int le = apdu[4] == 0 ? 256 : (apdu[4] & 0xff);
			return new ParsedApdu(new byte[0], le, false);
		}
		final int b4 = apdu[4] & 0xff;
		if (b4 != 0) {
			// Short Lc
			final int lc = b4;
			if (5 + lc == len) {
				return new ParsedApdu(Arrays.copyOfRange(apdu, 5, 5 + lc), 0, false);
			}
			if (5 + lc + 1 == len) {
				final int leByte = apdu[5 + lc] & 0xff;
				return new ParsedApdu(Arrays.copyOfRange(apdu, 5, 5 + lc), leByte == 0 ? 256 : leByte, false);
			}
			return null;
		}
		// Extended APDU (apdu[4] == 0x00)
		if (len == 7) {
			final int le = ((apdu[5] & 0xff) << 8) | (apdu[6] & 0xff);
			return new ParsedApdu(new byte[0], le == 0 ? 65536 : le, true);
		}
		if (len < 7) return null;
		final int lc = ((apdu[5] & 0xff) << 8) | (apdu[6] & 0xff);
		if (7 + lc == len) {
			return new ParsedApdu(Arrays.copyOfRange(apdu, 7, 7 + lc), 0, true);
		}
		if (7 + lc + 2 == len) {
			final int le = ((apdu[7 + lc] & 0xff) << 8) | (apdu[7 + lc + 1] & 0xff);
			return new ParsedApdu(Arrays.copyOfRange(apdu, 7, 7 + lc), le == 0 ? 65536 : le, true);
		}
		return null;
	}

	private static byte[] appendSw(final byte[] src, final int offset, final int length, final int sw) {
		final byte[] out = new byte[length + 2];
		System.arraycopy(src, offset, out, 0, length);
		out[length] = (byte) ((sw >>> 8) & 0xff);
		out[length + 1] = (byte) (sw & 0xff);
		return out;
	}

	private static byte[] sw(final int sw) {
		return new byte[]{(byte) ((sw >>> 8) & 0xff), (byte) (sw & 0xff)};
	}
}
