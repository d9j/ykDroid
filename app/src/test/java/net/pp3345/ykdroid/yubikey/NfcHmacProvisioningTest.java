package net.pp3345.ykdroid.yubikey;

import android.nfc.tech.IsoDep;

import org.junit.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.Assert.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

public class NfcHmacProvisioningTest {
	private static byte[] status(final int sequence, final int flags) {
		return new byte[]{5, 7, 1, (byte) sequence, (byte) flags, 0, (byte) 0x90, 0};
	}

	@Test
	public void sendsConfigurationAndChecksUpdatedStatus() throws Exception {
		final IsoDep tag = mock(IsoDep.class);
		final List<byte[]> commands = new ArrayList<>();
		when(tag.transceive(any(byte[].class))).thenAnswer(invocation -> {
			commands.add(((byte[]) invocation.getArgument(0)).clone());
			return commands.size() == 1 ? status(7, 1) : status(8, 3);
		});
		final byte[] secret = new byte[20];
		for (int i = 0; i < secret.length; i++) secret[i] = (byte) i;
		new NfcYubiKey(tag).configureHmac(Slot.CHALLENGE_HMAC_2, secret, true);
		final byte[] command = commands.get(1);
		assertEquals(63, command.length);
		assertEquals(1, command[1]);
		assertEquals(3, command[2]);
		assertEquals(58, command[4]);
		assertArrayEquals(new byte[]{16, 17, 18, 19, 0, 0}, Arrays.copyOfRange(command, 21, 27));
		assertArrayEquals(Arrays.copyOf(secret, 16), Arrays.copyOfRange(command, 27, 43));
		assertEquals(0x2e, command[52]);
		assertEquals(0x19, command[55]);
		assertEquals(0x54, command[56]);
		assertEquals(0, command[62]);
		verify(tag).connect();
		verify(tag).setTimeout(10000);
	}

	@Test
	public void obtainsStatusWhenFirmwareReturnsOnlySuccess() throws Exception {
		final IsoDep tag = mock(IsoDep.class);
		final List<byte[]> commands = new ArrayList<>();
		when(tag.transceive(any(byte[].class))).thenAnswer(invocation -> {
			commands.add(((byte[]) invocation.getArgument(0)).clone());
			switch (commands.size()) {
				case 1: return status(3, 0);
				case 2: return new byte[]{(byte) 0x90, 0};
				default: return status(4, 2);
			}
		});
		new NfcYubiKey(tag).configureHmac(Slot.CHALLENGE_HMAC_2, new byte[20], false);
		assertArrayEquals(new byte[]{0, 3, 0, 0, 0}, commands.get(2));
		assertEquals(0x26, commands.get(1)[52]);
	}

	@Test
	public void refusesOccupiedSlotsAndUnsupportedFirmware() throws Exception {
		final IsoDep tag = mock(IsoDep.class);
		when(tag.transceive(any(byte[].class))).thenReturn(status(7, 2));
		assertThrows(YubiKeyException.class, () -> new NfcYubiKey(tag).configureHmac(Slot.CHALLENGE_HMAC_2, new byte[20], true));
		verify(tag).transceive(any(byte[].class));
		clearInvocations(tag);
		when(tag.transceive(any(byte[].class))).thenReturn(new byte[]{2, 1, 0, 7, 0, 0, (byte) 0x90, 0});
		assertThrows(YubiKeyException.class, () -> new NfcYubiKey(tag).configureHmac(Slot.CHALLENGE_HMAC_2, new byte[20], true));
		verify(tag).transceive(any(byte[].class));
	}

	@Test
	public void checksSlotPresenceWithoutWriting() throws Exception {
		final IsoDep tag = mock(IsoDep.class);
		when(tag.transceive(any(byte[].class))).thenReturn(status(7, 1));
		final NfcYubiKey key = new NfcYubiKey(tag);
		assertTrue(key.isSlotConfigured(Slot.CHALLENGE_HMAC_1));
		assertFalse(key.isSlotConfigured(Slot.CHALLENGE_HMAC_2));
		verify(tag, times(2)).transceive(any(byte[].class));
	}

	@Test
	public void rejectsMalformedStatusOrRejectedConfiguration() throws Exception {
		final IsoDep tag = mock(IsoDep.class);
		when(tag.transceive(any(byte[].class))).thenReturn(new byte[]{5, 7, 1, (byte) 0x90, 0});
		assertThrows(YubiKeyException.class, () -> new NfcYubiKey(tag).isSlotConfigured(Slot.CHALLENGE_HMAC_2));
		when(tag.transceive(any(byte[].class))).thenReturn(status(7, 0), new byte[]{0x69, (byte) 0x85});
		assertThrows(YubiKeyException.class, () -> new NfcYubiKey(tag).configureHmac(Slot.CHALLENGE_HMAC_2, new byte[20], true));
	}

	@Test
	public void rejectsUnchangedProgrammingState() throws Exception {
		final IsoDep tag = mock(IsoDep.class);
		when(tag.transceive(any(byte[].class))).thenReturn(status(7, 0), status(7, 2));
		assertThrows(YubiKeyException.class, () -> new NfcYubiKey(tag).configureHmac(Slot.CHALLENGE_HMAC_2, new byte[20], true));
	}

	@Test
	public void supportsDocumentedOldNfcSequenceResetButRejectsUnconfiguredSlot() throws Exception {
		final IsoDep tag = mock(IsoDep.class);
		final byte[] before = {5, 4, 2, 7, 1, 0, (byte) 0x90, 0};
		final byte[] after = {5, 4, 2, 0, 3, 0, (byte) 0x90, 0};
		when(tag.transceive(any(byte[].class))).thenReturn(before, after);
		new NfcYubiKey(tag).configureHmac(Slot.CHALLENGE_HMAC_2, new byte[20], true);
		after[4] = 1;
		when(tag.transceive(any(byte[].class))).thenReturn(before, after);
		assertThrows(YubiKeyException.class, () -> new NfcYubiKey(tag).configureHmac(Slot.CHALLENGE_HMAC_2, new byte[20], true));
	}

	@Test
	public void validatesSecretBeforeNfcAccessAndClosesTransport() throws Exception {
		final IsoDep tag = mock(IsoDep.class);
		final NfcYubiKey key = new NfcYubiKey(tag);
		assertThrows(YubiKeyException.class, () -> key.configureHmac(Slot.CHALLENGE_HMAC_2, new byte[21], false));
		verifyNoInteractions(tag);
		key.close();
		verify(tag).close();
	}
}
