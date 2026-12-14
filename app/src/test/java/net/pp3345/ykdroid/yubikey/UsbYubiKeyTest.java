package net.pp3345.ykdroid.yubikey;

import android.hardware.usb.UsbDevice;
import android.hardware.usb.UsbDeviceConnection;
import android.hardware.usb.UsbInterface;

import org.junit.Before;
import org.junit.Test;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Queue;

import static org.junit.Assert.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

public class UsbYubiKeyTest {
	private UsbDevice device;
	private UsbDeviceConnection connection;
	private UsbInterface usbInterface;
	private UsbYubiKey key;
	private final byte[] frame = new byte[70];
	private final List<byte[]> sentReports = new ArrayList<>();
	private final Queue<byte[]> responses = new ArrayDeque<>();
	private boolean malformed;
	private boolean corruptCrc;
	private boolean failReset;

	@Before
	public void setUp() {
		device = mock(UsbDevice.class);
		connection = mock(UsbDeviceConnection.class);
		usbInterface = mock(UsbInterface.class);
		when(device.getVendorId()).thenReturn(UsbYubiKey.YUBICO_USB_VENDOR_ID);
		when(device.getInterfaceCount()).thenReturn(1);
		when(usbInterface.getInterfaceClass()).thenReturn(3);
		when(usbInterface.getInterfaceSubclass()).thenReturn(1);
		when(usbInterface.getInterfaceProtocol()).thenReturn(1);
		when(device.getInterface(0)).thenReturn(usbInterface);
		when(connection.claimInterface(usbInterface, true)).thenReturn(true);
		when(connection.controlTransfer(anyInt(), anyInt(), anyInt(), anyInt(), any(byte[].class), anyInt(), anyInt()))
				.thenAnswer(invocation -> {
					final int requestType = invocation.getArgument(0);
					final byte[] data = invocation.getArgument(4);
					if ((requestType & 0x80) != 0) {
						Arrays.fill(data, (byte) 0);
						if (!responses.isEmpty()) System.arraycopy(responses.remove(), 0, data, 0, 8);
					} else {
						sentReports.add(data.clone());
						if ((data[7] & 0xff) == 0x8f) return failReset ? -1 : 8;
						final int sequence = data[7] & 0x1f;
						System.arraycopy(data, 0, frame, sequence * 7, 7);
						if (sequence == 9) enqueueResponse();
					}
					return 8;
				});
		key = new UsbYubiKey(device, connection);
	}

	private void enqueueResponse() {
		final byte[] payload = new byte[28];
		for (int i = 0; i < 20; i++) payload[i] = (byte) i;
		// Complemented CRC-16 (reflected 0x8408) of bytes 00..13.
		payload[20] = 0x15;
		payload[21] = 0x43;
		if (corruptCrc) payload[20] ^= 1;
		for (int sequence = 0; sequence < 4; sequence++) {
			final byte[] report = new byte[8];
			System.arraycopy(payload, sequence * 7, report, 0, 7);
			report[7] = (byte) (0x40 | sequence);
			responses.add(report);
			if (malformed) {
				responses.add(new byte[8]);
				return;
			}
		}
		responses.add(new byte[]{0, 0, 0, 0, 0, 0, 0, 0x40});
	}

	@Test
	public void sendsPaddedChallengeAndReturnsVerifiedResponse() throws Exception {
		final byte[] expected = new byte[20];
		for (int i = 0; i < expected.length; i++) expected[i] = (byte) i;
		assertArrayEquals(expected, key.challengeResponse(Slot.CHALLENGE_HMAC_2, new byte[]{0x41, 0}));
		assertEquals(0x41, frame[0]);
		assertEquals(0, frame[1]);
		for (int i = 2; i < 64; i++) assertEquals(1, frame[i]);
		assertEquals(0x38, frame[64]);
		assertResetReport();
		verify(connection).releaseInterface(usbInterface);
	}

	@Test
	public void sendsDirectResetOnMalformedResponse() {
		malformed = true;
		assertThrows(InvalidResponseException.class, () -> key.challengeResponse(Slot.CHALLENGE_HMAC_1, new byte[]{1}));
		assertResetReport();
		verify(connection).releaseInterface(usbInterface);
	}

	@Test
	public void resetsAndRejectsBadCrc() {
		corruptCrc = true;
		assertThrows(CRC16Exception.class, () -> key.challengeResponse(Slot.CHALLENGE_HMAC_1, new byte[]{1}));
		assertResetReport();
		verify(connection).releaseInterface(usbInterface);
	}

	@Test
	public void reportsResetTransferFailureAndReleasesInterface() {
		failReset = true;
		assertThrows(YubiKeyException.class, () -> key.challengeResponse(Slot.CHALLENGE_HMAC_1, new byte[]{1}));
		verify(connection).releaseInterface(usbInterface);
	}

	@Test
	public void rejectsInvalidChallengesBeforeAccessingUsb() {
		for (byte[] challenge : new byte[][]{null, new byte[0], new byte[65]}) {
			assertThrows(InvalidChallengeException.class, () -> key.challengeResponse(Slot.CHALLENGE_HMAC_1, challenge));
		}
		verifyNoInteractions(connection);
	}

	@Test
	public void cancellationResetsKeyAndReleasesInterface() {
		Thread.currentThread().interrupt();
		try {
			assertThrows(YubiKeyException.class, () -> key.challengeResponse(Slot.CHALLENGE_HMAC_1, new byte[]{1}));
			assertTrue(Thread.currentThread().isInterrupted());
			assertResetReport();
			verify(connection).releaseInterface(usbInterface);
		} finally {
			Thread.interrupted();
		}
	}

	private void assertResetReport() {
		assertArrayEquals(new byte[]{0, 0, 0, 0, 0, 0, 0, (byte) 0x8f}, sentReports.get(sentReports.size() - 1));
	}
}
