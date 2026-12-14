package net.pp3345.ykdroid.nfc;

import net.pp3345.ykdroid.fido.Cbor;
import net.pp3345.ykdroid.fido.CtapAuthenticator;
import net.pp3345.ykdroid.fido.PasskeyVault;
import net.pp3345.ykdroid.yubikey.Slot;
import net.pp3345.ykdroid.yubikey.YubiOtpEmulator;

import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import static org.junit.Assert.*;

public final class NfcApduRouterTest {
	@Rule public TemporaryFolder directory = new TemporaryFolder();
	private PasskeyVault vault;
	private CtapAuthenticator authenticator;
	private NfcApduRouter router;
	private final byte[] otpSecret = new byte[]{
			9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19
	};

	@Before public void setUp() throws Exception {
		vault = new PasskeyVault(directory.newFolder());
		vault.enroll("nfc-test-password".toCharArray());
		authenticator = new CtapAuthenticator(vault, null, Collections.singletonList("nfc"));
		YubiOtpEmulator otp = new YubiOtpEmulator(new YubiOtpEmulator.SlotProvider() {
			@Override public boolean isConfigured(int slot) { return slot == 1; }
			@Override public byte[] computeHmac(int slot, byte[] challenge) {
				if (slot != 1) return null;
				try {
					Mac mac = Mac.getInstance("HmacSHA1");
					mac.init(new SecretKeySpec(otpSecret, "HmacSHA1"));
					return mac.doFinal(challenge);
				} catch (Exception e) {
					throw new AssertionError(e);
				}
			}
		});
		router = new NfcApduRouter(command -> {
			int code = command[0] & 0xff;
			CtapAuthenticator.Approval approval = (code == 1 || code == 2)
					? CtapAuthenticator.Approval.afterSystemDeviceAuthentication(command) : null;
			return authenticator.handle(command, approval);
		}, otp);
	}

	@After public void tearDown() {
		router.reset();
		authenticator.cancel();
		vault.lock();
	}

	@Test public void selectsFido2AndExecutesChainedMakeCredentialAndGetAssertion() throws Exception {
		byte[] select = router.process(shortApdu(0x00, 0xa4, 0x04, 0x00, NfcApduRouter.FIDO_AID, 0x00));
		assertEquals(0x9000, sw(select));
		assertEquals("FIDO_2_0", new String(Arrays.copyOf(select, select.length - 2), StandardCharsets.US_ASCII));

		// CTAP2 GetInfo over extended APDU.
		byte[] getInfoResp = router.process(extendedApdu(0x80, 0x10, 0x00, 0x00, new byte[]{0x04}));
		assertEquals(0x9000, sw(getInfoResp));
		assertEquals(0, getInfoResp[0]);
		Map<?, ?> info = (Map<?, ?>) Cbor.decode(Arrays.copyOfRange(getInfoResp, 1, getInfoResp.length - 2));
		assertEquals(Collections.singletonList("nfc"), info.get(9L));

		// Build a MakeCredential command and split across two chained short APDUs (CLA 0x90 + 0x80).
		byte[] clientHash = new byte[32];
		Arrays.fill(clientHash, (byte) 0x42);
		Map<Object, Object> params = new LinkedHashMap<>();
		params.put(1L, clientHash);
		params.put(2L, map("id", "nfc.example", "name", "NFC Example"));
		params.put(3L, map("id", "user1".getBytes(StandardCharsets.UTF_8), "name", "alice", "displayName", "Alice"));
		params.put(4L, Collections.singletonList(map("type", "public-key", "alg", -7L)));
		params.put(7L, map("rk", true, "uv", true));
		byte[] body = Cbor.encode(params);
		byte[] ctapMake = new byte[1 + body.length];
		ctapMake[0] = 0x01;
		System.arraycopy(body, 0, ctapMake, 1, body.length);

		int split = ctapMake.length / 2;
		byte[] part1 = router.process(shortApdu(0x90, 0x10, 0x00, 0x00, Arrays.copyOfRange(ctapMake, 0, split), -1));
		assertEquals(0x9000, sw(part1));
		// Request short-APDU response with Le=0x40 to force multi-chunk 61xx + GET RESPONSE reassembly.
		byte[] firstChunk = router.process(shortApdu(0x80, 0x10, 0x00, 0x00,
				Arrays.copyOfRange(ctapMake, split, ctapMake.length), 0x40));
		byte[] fullMakeResp = collectChainedResponse(firstChunk, 0x40);
		assertEquals(0, fullMakeResp[0]);
		Map<?, ?> created = (Map<?, ?>) Cbor.decode(Arrays.copyOfRange(fullMakeResp, 1, fullMakeResp.length));
		assertEquals("none", created.get(1L));

		// Discoverable GetAssertion over NFC.
		Map<Object, Object> gaParams = new LinkedHashMap<>();
		gaParams.put(1L, "nfc.example");
		gaParams.put(2L, clientHash);
		gaParams.put(5L, map("uv", true, "up", true));
		byte[] gaBody = Cbor.encode(gaParams);
		byte[] ctapGa = new byte[1 + gaBody.length];
		ctapGa[0] = 0x02;
		System.arraycopy(gaBody, 0, ctapGa, 1, gaBody.length);
		byte[] gaResp = router.process(extendedApdu(0x80, 0x10, 0x00, 0x00, ctapGa));
		assertEquals(0x9000, sw(gaResp));
		assertEquals(0, gaResp[0]);
	}

	@Test public void selectsYubiKeyOtpAppletAndAnswersHmacChallenge() throws Exception {
		byte[] select = router.process(shortApdu(0x00, 0xa4, 0x04, 0x00, YubiOtpEmulator.OTP_AID, 0x00));
		assertEquals(0x9000, sw(select));
		assertEquals(8, select.length); // 6-byte status + 9000
		assertEquals(5, select[0]);
		assertEquals(0x01, select[4] & 0xff); // slot 1 configured

		byte[] challenge = "nfc-yubikey-challenge".getBytes(StandardCharsets.UTF_8);
		byte[] resp = router.process(shortApdu(0x00, 0x01, Slot.CHALLENGE_HMAC_1.getAddress() & 0xff, 0x00, challenge, 0x00));
		assertEquals(0x9000, sw(resp));
		assertEquals(22, resp.length);
		Mac mac = Mac.getInstance("HmacSHA1");
		mac.init(new SecretKeySpec(otpSecret, "HmacSHA1"));
		assertArrayEquals(mac.doFinal(challenge), Arrays.copyOf(resp, 20));
	}

	@Test public void rejectsUnknownAidAndUnselectedCommands() {
		assertEquals(0x6985, sw(router.process(new byte[]{(byte) 0x80, 0x10, 0x00, 0x00, 0x01, 0x04})));
		assertEquals(0x6a82, sw(router.process(shortApdu(0x00, 0xa4, 0x04, 0x00, new byte[]{1, 2, 3, 4, 5}, 0x00))));
	}

	private byte[] collectChainedResponse(byte[] chunk, int le) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		byte[] current = chunk;
		while (true) {
			out.write(current, 0, current.length - 2);
			int status = sw(current);
			if (status == 0x9000) return out.toByteArray();
			assertEquals(0x6100, status & 0xff00);
			current = router.process(new byte[]{0x00, (byte) 0xc0, 0x00, 0x00, (byte) le});
		}
	}

	private static byte[] shortApdu(int cla, int ins, int p1, int p2, byte[] data, int le) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		out.write(cla); out.write(ins); out.write(p1); out.write(p2);
		if (data != null && data.length > 0) {
			out.write(data.length);
			out.write(data, 0, data.length);
		}
		if (le >= 0) out.write(le);
		return out.toByteArray();
	}

	private static byte[] extendedApdu(int cla, int ins, int p1, int p2, byte[] data) {
		ByteArrayOutputStream out = new ByteArrayOutputStream();
		out.write(cla); out.write(ins); out.write(p1); out.write(p2);
		out.write(0);
		out.write((data.length >>> 8) & 0xff);
		out.write(data.length & 0xff);
		out.write(data, 0, data.length);
		out.write(0); out.write(0); // Le = 65536
		return out.toByteArray();
	}

	private static int sw(byte[] response) {
		return ((response[response.length - 2] & 0xff) << 8) | (response[response.length - 1] & 0xff);
	}

	private static Map<Object, Object> map(Object... values) {
		Map<Object, Object> result = new LinkedHashMap<>();
		for (int i = 0; i < values.length; i += 2) result.put(values[i], values[i + 1]);
		return result;
	}
}
