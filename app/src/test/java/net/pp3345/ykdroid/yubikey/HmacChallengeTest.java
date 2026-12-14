package net.pp3345.ykdroid.yubikey;

import org.junit.Test;

import java.util.Arrays;

import static org.junit.Assert.*;

public class HmacChallengeTest {
	@Test
	public void preservesTrailingZeroes() throws Exception {
		final byte[] challenge = {0x41, 0, 0};
		final byte[] payload = HmacChallenge.prepare(challenge);
		assertEquals(64, payload.length);
		assertArrayEquals(challenge, Arrays.copyOf(payload, challenge.length));
		for (int i = challenge.length; i < payload.length; i++) {
			assertEquals(1, payload[i]);
		}
		assertFalse(Arrays.equals(HmacChallenge.prepare(new byte[]{0x41}), payload));
	}

	@Test
	public void padsNonzeroEndingWithZeroes() throws Exception {
		final byte[] payload = HmacChallenge.prepare(new byte[]{0x41});
		assertEquals(0x41, payload[0]);
		for (int i = 1; i < payload.length; i++) {
			assertEquals(0, payload[i]);
		}
	}

	@Test
	public void preservesFullLengthChallengeWithoutAliasing() throws Exception {
		final byte[] challenge = new byte[64];
		Arrays.fill(challenge, (byte) 0x42);
		challenge[63] = 0;
		final byte[] payload = HmacChallenge.prepare(challenge);
		assertArrayEquals(challenge, payload);
		assertNotSame(challenge, payload);
	}

	@Test
	public void acceptsBoundaryLengths() throws Exception {
		for (int length : new int[]{1, 63, 64}) {
			assertTrue(HmacChallenge.isValid(new byte[length]));
			assertEquals(64, HmacChallenge.prepare(new byte[length]).length);
		}
	}

	@Test
	public void rejectsInvalidChallenges() {
		for (byte[] challenge : new byte[][]{null, new byte[0], new byte[65], new byte[256]}) {
			assertFalse(HmacChallenge.isValid(challenge));
			assertThrows(InvalidChallengeException.class, () -> HmacChallenge.prepare(challenge));
		}
	}
}
