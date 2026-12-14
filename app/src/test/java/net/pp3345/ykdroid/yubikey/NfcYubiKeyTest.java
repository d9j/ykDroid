package net.pp3345.ykdroid.yubikey;

import android.nfc.tech.IsoDep;

import org.junit.Test;
import org.mockito.ArgumentCaptor;

import java.util.List;

import static org.junit.Assert.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

public class NfcYubiKeyTest {
	@Test
	public void sendsPaddedChallengeAndReturnsOnlyPayload() throws Exception {
		final IsoDep tag = mock(IsoDep.class);
		final byte[] response = new byte[22];
		response[20] = (byte) 0x90;
		when(tag.transceive(any(byte[].class))).thenReturn(new byte[]{(byte) 0x90, 0}, response);
		assertArrayEquals(new byte[20], new NfcYubiKey(tag).challengeResponse(Slot.CHALLENGE_HMAC_1, new byte[]{0x41, 0}));
		final ArgumentCaptor<byte[]> captor = ArgumentCaptor.forClass(byte[].class);
		verify(tag, times(2)).transceive(captor.capture());
		final List<byte[]> commands = captor.getAllValues();
		final byte[] command = commands.get(1);
		assertEquals(70, command.length);
		assertEquals(0x01, command[1]);
		assertEquals(0x30, command[2]);
		assertEquals(64, command[4]);
		assertEquals(0x41, command[5]);
		assertEquals(0, command[6]);
		for (int i = 7; i < 69; i++) assertEquals(1, command[i]);
		assertEquals(0, command[69]);
	}

	@Test
	public void rejectsShortSuccessfulResponse() throws Exception {
		final IsoDep tag = mock(IsoDep.class);
		final byte[] response = new byte[20];
		response[18] = (byte) 0x90;
		when(tag.transceive(any(byte[].class))).thenReturn(new byte[]{(byte) 0x90, 0}, response);
		assertThrows(FailedOperationException.class, () -> new NfcYubiKey(tag).challengeResponse(Slot.CHALLENGE_HMAC_1, new byte[]{1}));
	}

	@Test
	public void rejectsInvalidChallengesBeforeAccessingNfc() {
		final IsoDep tag = mock(IsoDep.class);
		for (byte[] challenge : new byte[][]{null, new byte[0], new byte[65]}) {
			assertThrows(InvalidChallengeException.class, () -> new NfcYubiKey(tag).challengeResponse(Slot.CHALLENGE_HMAC_1, challenge));
		}
		verifyNoInteractions(tag);
	}
}
