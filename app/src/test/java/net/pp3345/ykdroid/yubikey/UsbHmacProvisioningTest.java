package net.pp3345.ykdroid.yubikey;

import android.hardware.usb.UsbDevice;
import android.hardware.usb.UsbDeviceConnection;
import android.hardware.usb.UsbInterface;

import org.junit.Before;
import org.junit.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.Assert.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

public class UsbHmacProvisioningTest {
	private UsbDevice device;
	private UsbDeviceConnection connection;
	private UsbInterface otp;
	private UsbYubiKey key;
	private byte[] status = {0, 5, 7, 1, 7, 1, 0, 0};
	private final byte[] frame = new byte[70];
	private final List<byte[]> sent = new ArrayList<>();
	private boolean rejectWrite;
	private boolean failTransfer;

	@Before
	public void setUp() {
		device = mock(UsbDevice.class);
		connection = mock(UsbDeviceConnection.class);
		otp = mock(UsbInterface.class);
		when(device.getVendorId()).thenReturn(UsbYubiKey.YUBICO_USB_VENDOR_ID);
		when(device.getInterfaceCount()).thenReturn(2);
		when(device.getInterface(0)).thenReturn(mock(UsbInterface.class));
		when(device.getInterface(1)).thenReturn(otp);
		when(otp.getInterfaceClass()).thenReturn(3);
		when(otp.getInterfaceSubclass()).thenReturn(1);
		when(otp.getInterfaceProtocol()).thenReturn(1);
		when(otp.getId()).thenReturn(3);
		when(connection.claimInterface(otp, true)).thenReturn(true);
		when(connection.controlTransfer(anyInt(), anyInt(), anyInt(), anyInt(), any(byte[].class), anyInt(), anyInt()))
				.thenAnswer(invocation -> {
					assertEquals(3, (int) invocation.getArgument(3));
					final int requestType = invocation.getArgument(0);
					final byte[] data = invocation.getArgument(4);
					if ((requestType & 0x80) != 0) {
						System.arraycopy(status, 0, data, 0, 8);
					} else {
						sent.add(data.clone());
						if (failTransfer) return -1;
						final int sequence = data[7] & 0x1f;
						System.arraycopy(data, 0, frame, sequence * 7, 7);
						if (sequence == 9 && !rejectWrite) {
							status[4]++;
							status[5] |= frame[64] == 1 ? 1 : 2;
						}
					}
					return 8;
				});
		key = new UsbYubiKey(device, connection);
	}

	@Test
	public void programsCorrectConfigurationAndWaitsForStatusAcknowledgment() throws Exception {
		final byte[] secret = new byte[20];
		for (int i = 0; i < secret.length; i++) secret[i] = (byte) i;
		assertTrue(key.isSlotConfigured(Slot.CHALLENGE_HMAC_1));
		assertFalse(key.isSlotConfigured(Slot.CHALLENGE_HMAC_2));
		key.configureHmac(Slot.CHALLENGE_HMAC_2, secret, true);
		assertArrayEquals(new byte[]{16, 17, 18, 19, 0, 0}, Arrays.copyOfRange(frame, 16, 22));
		assertArrayEquals(Arrays.copyOf(secret, 16), Arrays.copyOfRange(frame, 22, 38));
		assertEquals(0x04, frame[45]);
		assertEquals(0x40, frame[46]);
		assertEquals(0x2e, frame[47]);
		// Fixed wire-format checksum vector for secret 00..13 and touch enabled.
		assertEquals(0x19, frame[50]);
		assertEquals(0x54, frame[51]);
		for (int i = 52; i < 64; i++) assertEquals(0, frame[i]);
		assertEquals(3, frame[64]);
		assertEquals(0x80, sent.get(0)[7] & 0xff);
		assertEquals(0x89, sent.get(sent.size() - 1)[7] & 0xff);
		assertTrue(key.isSlotConfigured(Slot.CHALLENGE_HMAC_2));
		verify(connection, times(4)).releaseInterface(otp);
	}

	@Test
	public void refusesOccupiedSlotWithoutSendingAWrite() {
		assertThrows(YubiKeyException.class, () -> key.configureHmac(Slot.CHALLENGE_HMAC_1, new byte[20], true));
		assertTrue(sent.isEmpty());
		verify(connection).releaseInterface(otp);
	}

	@Test
	public void rejectsUnsupportedFirmwareAndOnlyKeyBeforeProgramming() {
		status[1] = 2;
		status[2] = 1;
		assertThrows(YubiKeyException.class, () -> key.configureHmac(Slot.CHALLENGE_HMAC_2, new byte[20], true));
		assertTrue(sent.isEmpty());
		clearInvocations(connection);
		when(device.getVendorId()).thenReturn(0x1d50);
		assertThrows(YubiKeyException.class, () -> key.configureHmac(Slot.CHALLENGE_HMAC_2, new byte[20], true));
		verifyNoInteractions(connection);
	}

	@Test
	public void refusesFidoOnlyInterfaceBeforeClaiming() {
		when(otp.getInterfaceProtocol()).thenReturn(0);
		assertThrows(YubiKeyException.class, () -> key.configureHmac(Slot.CHALLENGE_HMAC_2, new byte[20], true));
		verifyNoInteractions(connection);
	}

	@Test
	public void rejectsProgrammingWithoutSequenceUpdate() {
		rejectWrite = true;
		assertThrows(YubiKeyException.class, () -> key.configureHmac(Slot.CHALLENGE_HMAC_2, new byte[20], true));
		assertFalse(sent.isEmpty());
		verify(connection).releaseInterface(otp);
	}

	@Test
	public void releasesInterfaceOnTransferFailure() {
		failTransfer = true;
		assertThrows(YubiKeyException.class, () -> key.configureHmac(Slot.CHALLENGE_HMAC_2, new byte[20], true));
		verify(connection).releaseInterface(otp);
	}

	@Test
	public void validatesSecretBeforeUsbAccessAndClosesTransport() {
		assertThrows(YubiKeyException.class, () -> key.configureHmac(Slot.CHALLENGE_HMAC_2, new byte[19], true));
		verifyNoInteractions(connection);
		key.close();
		verify(connection).close();
	}
}
