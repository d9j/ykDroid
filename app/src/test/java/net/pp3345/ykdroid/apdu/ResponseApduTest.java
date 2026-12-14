package net.pp3345.ykdroid.apdu;

import net.pp3345.ykdroid.apdu.response.ykoath.PutResponseApdu;
import net.pp3345.ykdroid.yubikey.InvalidResponseException;

import org.junit.Test;

import static org.junit.Assert.*;

public class ResponseApduTest {
	@Test
	public void rejectsMissingStatusWords() {
		for (byte[] response : new byte[][]{null, new byte[0], new byte[]{(byte) 0x90}}) {
			assertFalse(new ResponseApdu(response).isSuccess());
		}
	}

	@Test
	public void acceptsStatusOnlyForGenericCommands() {
		assertTrue(new ResponseApdu(new byte[]{(byte) 0x90, 0}).isSuccess());
	}

	@Test
	public void rejectsMalformedHmacResponses() {
		for (int length : new int[]{0, 1, 2, 19, 20, 21, 23, 64}) {
			final byte[] bytes = new byte[length];
			if (length >= 2) bytes[length - 2] = (byte) 0x90;
			final PutResponseApdu response = new PutResponseApdu(bytes);
			assertFalse(response.isSuccess());
			assertThrows(InvalidResponseException.class, response::getResult);
		}
		assertFalse(new PutResponseApdu(null).isSuccess());
	}

	@Test
	public void returnsOnlyHmacPayload() throws Exception {
		final byte[] bytes = new byte[22];
		final byte[] expected = new byte[20];
		for (int i = 0; i < 20; i++) bytes[i] = expected[i] = (byte) i;
		bytes[20] = (byte) 0x90;
		final PutResponseApdu response = new PutResponseApdu(bytes);
		assertTrue(response.isSuccess());
		assertArrayEquals(expected, response.getResult());
	}

	@Test
	public void rejectsErrorStatusEvenWithCorrectLength() {
		final byte[] bytes = new byte[22];
		bytes[20] = 0x69;
		bytes[21] = (byte) 0x85;
		final PutResponseApdu response = new PutResponseApdu(bytes);
		assertFalse(response.isSuccess());
		assertThrows(InvalidResponseException.class, response::getResult);
	}
}
