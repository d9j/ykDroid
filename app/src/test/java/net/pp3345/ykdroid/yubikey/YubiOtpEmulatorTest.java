package net.pp3345.ykdroid.yubikey;

import android.hardware.usb.UsbDevice;
import android.hardware.usb.UsbDeviceConnection;
import android.hardware.usb.UsbInterface;
import android.nfc.tech.IsoDep;

import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import static org.junit.Assert.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

public final class YubiOtpEmulatorTest {
	private static final byte[] SLOT2_SECRET = new byte[]{
			1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20
	};

	@Test public void interoperatesWithUsbYubiKeyDriverForStatusSerialAndHmacChallenges() throws Exception {
		YubiOtpEmulator emulator = new YubiOtpEmulator(slot2Provider(), 0x01020304);

		UsbDevice device = mock(UsbDevice.class);
		UsbDeviceConnection connection = mock(UsbDeviceConnection.class);
		UsbInterface usbInterface = mock(UsbInterface.class);
		when(device.getVendorId()).thenReturn(UsbYubiKey.YUBICO_USB_VENDOR_ID);
		when(device.getProductId()).thenReturn(0x0403);
		when(device.getInterfaceCount()).thenReturn(1);
		when(usbInterface.getInterfaceClass()).thenReturn(3);
		when(usbInterface.getInterfaceSubclass()).thenReturn(1);
		when(usbInterface.getInterfaceProtocol()).thenReturn(1);
		when(device.getInterface(0)).thenReturn(usbInterface);
		when(connection.claimInterface(usbInterface, true)).thenReturn(true);
		when(connection.controlTransfer(anyInt(), anyInt(), anyInt(), anyInt(), any(byte[].class), anyInt(), anyInt()))
				.thenAnswer(invocation -> {
					int reqType = invocation.getArgument(0);
					byte[] data = invocation.getArgument(4);
					if ((reqType & 0x80) != 0) {
						byte[] report = emulator.getFeatureReport();
						System.arraycopy(report, 0, data, 0, 8);
					} else {
						emulator.setFeatureReport(data.clone());
					}
					return 8;
				});

		assertTrue(UsbYubiKey.Type.isDeviceKnown(device));
		assertEquals(UsbYubiKey.Type.YK4_OTP_U2F, UsbYubiKey.Type.lookupDeviceType(device));

		UsbYubiKey usbKey = new UsbYubiKey(device, connection);
		assertEquals(0x01020304, usbKey.getSerialNumber());
		assertFalse(usbKey.isSlotConfigured(Slot.CHALLENGE_HMAC_1));
		assertTrue(usbKey.isSlotConfigured(Slot.CHALLENGE_HMAC_2));

		byte[] challenge = "keepassxc-challenge-vector".getBytes(StandardCharsets.UTF_8);
		assertArrayEquals(expectedHmac(SLOT2_SECRET, challenge),
				usbKey.challengeResponse(Slot.CHALLENGE_HMAC_2, challenge));

		byte[] trailingZero = new byte[]{0x11, 0x22, 0x00, 0x00};
		assertArrayEquals(expectedHmac(SLOT2_SECRET, trailingZero),
				usbKey.challengeResponse(Slot.CHALLENGE_HMAC_2, trailingZero));
	}

	@Test public void interoperatesWithNfcYubiKeyDriverForStatusAndHmac() throws Exception {
		YubiOtpEmulator emulator = new YubiOtpEmulator(slot2Provider(), 0x01020304);
		IsoDep tag = mock(IsoDep.class);
		when(tag.isConnected()).thenReturn(true);
		when(tag.transceive(any(byte[].class))).thenAnswer(invocation -> {
			byte[] apdu = invocation.getArgument(0);
			int cla = apdu[0] & 0xff;
			int ins = apdu[1] & 0xff;
			int p1 = apdu[2] & 0xff;
			int p2 = apdu[3] & 0xff;
			if (cla == 0x00 && ins == 0xa4 && p1 == 0x04) return emulator.selectResponse();
			byte[] data = apdu.length > 5 ? Arrays.copyOfRange(apdu, 5, 5 + (apdu[4] & 0xff)) : new byte[0];
			return emulator.processApdu(cla, ins, p1, p2, data);
		});

		NfcYubiKey nfcKey = new NfcYubiKey(tag);
		assertFalse(nfcKey.isSlotConfigured(Slot.CHALLENGE_HMAC_1));
		assertTrue(nfcKey.isSlotConfigured(Slot.CHALLENGE_HMAC_2));

		byte[] challenge = "nfc-hmac-challenge".getBytes(StandardCharsets.UTF_8);
		assertArrayEquals(expectedHmac(SLOT2_SECRET, challenge),
				nfcKey.challengeResponse(Slot.CHALLENGE_HMAC_2, challenge));
	}

	@Test public void emitsDeviceInfoTlvWithSerialVersionAndCapabilities() {
		YubiOtpEmulator emulator = new YubiOtpEmulator(slot2Provider(), 0x11223344);
		byte[] apduResp = emulator.processApdu(0x00, 0x01, Slot.YUBIKEY_4_CAPABILITIES.getAddress() & 0xff, 0x00, new byte[0]);
		assertTrue(apduResp.length > 10);
		assertEquals((byte) 0x90, apduResp[apduResp.length - 2]);
		assertEquals((byte) 0x00, apduResp[apduResp.length - 1]);
		assertEquals(apduResp.length - 3, apduResp[0] & 0xff);
	}

	private static YubiOtpEmulator.SlotProvider slot2Provider() {
		return new YubiOtpEmulator.SlotProvider() {
			@Override public boolean isConfigured(int slot) { return slot == 2; }
			@Override public byte[] computeHmac(int slot, byte[] challenge) {
				if (slot != 2) return null;
				int length = challenge.length;
				if (length == 64) {
					byte delimiter = challenge[63];
					while (length > 0 && challenge[length - 1] == delimiter) length--;
				}
				try {
					return expectedHmac(SLOT2_SECRET, Arrays.copyOf(challenge, length));
				} catch (Exception e) {
					throw new AssertionError(e);
				}
			}
		};
	}

	private static byte[] expectedHmac(byte[] secret, byte[] message) throws Exception {
		Mac mac = Mac.getInstance("HmacSHA1");
		mac.init(new SecretKeySpec(secret, "HmacSHA1"));
		return mac.doFinal(message);
	}
}
