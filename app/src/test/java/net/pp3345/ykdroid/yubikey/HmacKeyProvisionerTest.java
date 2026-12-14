package net.pp3345.ykdroid.yubikey;

import net.pp3345.ykdroid.YubiKey;

import org.junit.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

import static org.junit.Assert.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

public class HmacKeyProvisionerTest {
	@Test
	public void verifiesFreshLongAndShortVariableLengthChallenges() throws Exception {
		final YubiKey key = mock(YubiKey.class);
		final byte[] secret = new byte[20];
		final List<byte[]> challenges = new ArrayList<>();
		when(key.challengeResponse(eq(Slot.CHALLENGE_HMAC_2), any(byte[].class))).thenAnswer(invocation -> {
			final byte[] challenge = invocation.getArgument(1);
			challenges.add(challenge.clone());
			return calculateLt64Response(secret, challenge);
		});
		HmacKeyProvisioner.configureAndVerify(key, Slot.CHALLENGE_HMAC_2, secret, true);
		verify(key).configureHmac(Slot.CHALLENGE_HMAC_2, secret, true);
		assertEquals(63, challenges.get(0).length);
		assertEquals(32, challenges.get(1).length);
		assertArrayEquals(new byte[20], secret);
		assertTrue(HmacKeyProvisioner.verify(key, Slot.CHALLENGE_HMAC_2, secret));
		assertFalse(Arrays.equals(challenges.get(0), challenges.get(2)));
	}

	@Test
	public void rejectsWrongSecretAndUnexpectedResponseLength() throws Exception {
		final YubiKey key = mock(YubiKey.class);
		when(key.challengeResponse(any(Slot.class), any(byte[].class))).thenReturn(new byte[20]);
		assertFalse(HmacKeyProvisioner.verify(key, Slot.CHALLENGE_HMAC_1, new byte[20]));
		assertThrows(YubiKeyException.class, () ->
				HmacKeyProvisioner.configureAndVerify(key, Slot.CHALLENGE_HMAC_1, new byte[20], false));
		when(key.challengeResponse(any(Slot.class), any(byte[].class))).thenReturn(new byte[19]);
		assertFalse(HmacKeyProvisioner.verify(key, Slot.CHALLENGE_HMAC_1, new byte[20]));
	}

	@Test
	public void rejectsFixedLengthSlotDuringVariableLengthVerification() throws Exception {
		final YubiKey key = mock(YubiKey.class);
		final byte[] secret = new byte[20];
		when(key.challengeResponse(any(Slot.class), any(byte[].class))).thenAnswer(invocation -> {
			final byte[] challenge = invocation.getArgument(1);
			final Mac mac = Mac.getInstance("HmacSHA1");
			mac.init(new SecretKeySpec(secret, "HmacSHA1"));
			return mac.doFinal(HmacChallenge.prepare(challenge));
		});
		assertFalse(HmacKeyProvisioner.verify(key, Slot.CHALLENGE_HMAC_1, secret));
		verify(key).challengeResponse(any(Slot.class), any(byte[].class));
	}

	private static byte[] calculateLt64Response(final byte[] secret, final byte[] challenge) throws Exception {
		// Model the physical LT64 key's interpretation of the padded 64-byte wire payload.
		// The final byte is always a delimiter and its whole trailing run is removed,
		// even when an unpadded 64-byte challenge is submitted.
		final byte[] wireChallenge = HmacChallenge.prepare(challenge);
		int messageLength = wireChallenge.length;
		final byte delimiter = wireChallenge[wireChallenge.length - 1];
		while (messageLength > 0 && wireChallenge[messageLength - 1] == delimiter) messageLength--;
		final Mac mac = Mac.getInstance("HmacSHA1");
		mac.init(new SecretKeySpec(secret, "HmacSHA1"));
		return mac.doFinal(Arrays.copyOf(wireChallenge, messageLength));
	}

	@Test
	public void validatesInputsBeforeProgramming() {
		final YubiKey key = mock(YubiKey.class);
		for (final byte[] secret : new byte[][]{null, new byte[19], new byte[21]}) {
			assertThrows(YubiKeyException.class, () ->
					HmacKeyProvisioner.configureAndVerify(key, Slot.CHALLENGE_HMAC_2, secret, true));
		}
		assertThrows(InvalidSlotException.class, () ->
				HmacKeyProvisioner.configureAndVerify(key, Slot.CONFIG_2, new byte[20], true));
		assertThrows(InvalidSlotException.class, () ->
				HmacKeyProvisioner.configureAndVerify(key, null, new byte[20], true));
		verifyNoInteractions(key);
	}
}
