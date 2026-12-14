package net.pp3345.ykdroid.wireless;

import org.junit.Test;

import java.io.File;
import java.nio.file.Files;
import java.security.SecureRandom;

import static org.junit.Assert.*;

public final class WirelessPairStoreTest {

	@Test
	public void persistsDeviceIdAndPairedPeersAcrossReload() throws Exception {
		File dir = Files.createTempDirectory("pair-store-test").toFile();
		dir.deleteOnExit();
		File storeFile = new File(dir, "pairs.dat");

		SecureRandom random = new SecureRandom();
		byte[] clientId = new byte[WirelessPairStore.CLIENT_ID_LEN];
		random.nextBytes(clientId);

		WirelessPairStore store1 = new WirelessPairStore(storeFile, random);
		assertFalse(store1.hasPairedPeers());
		String deviceId = store1.getDeviceIdHex();
		assertEquals(32, deviceId.length());

		byte[] key = store1.registerPeer(clientId, "WORKSTATION-WIN11");
		assertEquals(WirelessPairStore.PAIR_KEY_LEN, key.length);
		assertTrue(store1.hasPairedPeers());

		WirelessPairStore store2 = new WirelessPairStore(storeFile, random);
		assertEquals(deviceId, store2.getDeviceIdHex());
		assertTrue(store2.hasPairedPeers());
		assertArrayEquals(key, store2.lookupKey(clientId));
		assertEquals("WORKSTATION-WIN11", store2.lookupName(clientId));

		store2.clearPeers();
		assertFalse(store2.hasPairedPeers());
		assertNull(store2.lookupKey(clientId));

		WirelessPairStore store3 = new WirelessPairStore(storeFile, random);
		assertFalse(store3.hasPairedPeers());
		assertEquals(deviceId, store3.getDeviceIdHex());
	}
}
