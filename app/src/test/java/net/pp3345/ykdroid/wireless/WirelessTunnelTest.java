package net.pp3345.ykdroid.wireless;

import org.junit.Test;

import java.io.IOException;
import java.io.PipedInputStream;
import java.io.PipedOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.Assert.*;

public final class WirelessTunnelTest {

	@Test
	public void pairingCodeAndPersistentKeyHandshakesRoundTrip() throws Exception {
		SecureRandom random = new SecureRandom();
		byte[] clientId = new byte[WirelessTunnel.CLIENT_ID_LEN];
		random.nextBytes(clientId);

		// 1. One-time pairing code handshake
		runRoundTrip(clientId, random,
				(mode, id) -> mode == WirelessTunnel.AUTH_MODE_CODE
						? "490501".getBytes(StandardCharsets.UTF_8) : null,
				(in, out) -> WirelessTunnel.connectClientWithCode(in, out, clientId, "490 501", random));

		// 2. Persistent 256-bit key handshake (zero PIN!)
		byte[] persistentKey = new byte[WirelessPairStore.PAIR_KEY_LEN];
		random.nextBytes(persistentKey);
		runRoundTrip(clientId, random,
				(mode, id) -> mode == WirelessTunnel.AUTH_MODE_PERSISTENT && Arrays.equals(clientId, id)
						? persistentKey.clone() : null,
				(in, out) -> WirelessTunnel.connectClientWithKey(in, out, clientId, persistentKey, random));
	}

	private interface ClientDialer {
		WirelessTunnel dial(PipedInputStream in, PipedOutputStream out) throws IOException;
	}

	private static void runRoundTrip(byte[] clientId, SecureRandom random,
	                                 WirelessTunnel.ServerSecretResolver resolver,
	                                 ClientDialer dialer) throws Exception {
		PipedOutputStream c2sOut = new PipedOutputStream();
		PipedInputStream c2sIn = new PipedInputStream(c2sOut, 16384);
		PipedOutputStream s2cOut = new PipedOutputStream();
		PipedInputStream s2cIn = new PipedInputStream(s2cOut, 16384);

		ExecutorService exec = Executors.newSingleThreadExecutor();
		try {
			Future<WirelessTunnel.ServerHandshake> serverFuture = exec.submit(() ->
					WirelessTunnel.acceptServer(c2sIn, s2cOut, resolver, random));
			try (WirelessTunnel client = dialer.dial(s2cIn, c2sOut);
			     WirelessTunnel server = serverFuture.get().tunnel) {
				byte[] ping = new byte[]{1, 2, 3, 4};
				client.writeFrame(WirelessTunnel.TYPE_PING, ping);
				WirelessTunnel.Frame received = server.readFrame();
				assertEquals(WirelessTunnel.TYPE_PING, received.type);
				assertArrayEquals(ping, received.payload);

				byte[] usbip = new byte[48];
				usbip[3] = 3;
				server.writeFrame(WirelessTunnel.TYPE_USBIP, usbip);
				WirelessTunnel.Frame reply = client.readFrame();
				assertEquals(WirelessTunnel.TYPE_USBIP, reply.type);
				assertArrayEquals(usbip, reply.payload);
			}
		} finally {
			exec.shutdownNow();
		}
	}

	@Test
	public void rejectsWrongPairingCodeAndClosedPairingWindow() throws Exception {
		SecureRandom random = new SecureRandom();
		byte[] clientId = new byte[WirelessTunnel.CLIENT_ID_LEN];
		random.nextBytes(clientId);

		// Wrong code
		PipedOutputStream c2sOut = new PipedOutputStream();
		PipedInputStream c2sIn = new PipedInputStream(c2sOut, 16384);
		PipedOutputStream s2cOut = new PipedOutputStream();
		PipedInputStream s2cIn = new PipedInputStream(s2cOut, 16384);
		ExecutorService exec = Executors.newSingleThreadExecutor();
		try {
			Future<Exception> serverFuture = exec.submit(() -> {
				try {
					WirelessTunnel.acceptServer(c2sIn, s2cOut,
							(m, id) -> "123456".getBytes(StandardCharsets.UTF_8), random).tunnel.close();
					return null;
				} catch (Exception e) {
					return e;
				}
			});
			try (WirelessTunnel ignored = WirelessTunnel.connectClientWithCode(s2cIn, c2sOut, clientId, "654321", random)) {
				fail("Expected AuthenticationException");
			} catch (WirelessTunnel.AuthenticationException expected) {
				// Expected
			} finally {
				c2sOut.close();
			}
			assertNotNull(serverFuture.get());
		} finally {
			exec.shutdownNow();
		}

		// Closed pairing mode returns explicit HANDSHAKE_PAIRING_CLOSED
		PipedOutputStream c2sOut2 = new PipedOutputStream();
		PipedInputStream c2sIn2 = new PipedInputStream(c2sOut2, 16384);
		PipedOutputStream s2cOut2 = new PipedOutputStream();
		PipedInputStream s2cIn2 = new PipedInputStream(s2cOut2, 16384);
		ExecutorService exec2 = Executors.newSingleThreadExecutor();
		try {
			Future<Exception> sf = exec2.submit(() -> {
				try {
					WirelessTunnel.acceptServer(c2sIn2, s2cOut2, (m, id) -> null, random).tunnel.close();
					return null;
				} catch (Exception e) {
					return e;
				}
			});
			try (WirelessTunnel ignored = WirelessTunnel.connectClientWithCode(s2cIn2, c2sOut2, clientId, "123456", random)) {
				fail("Expected HANDSHAKE_PAIRING_CLOSED");
			} catch (WirelessTunnel.AuthenticationException expected) {
				assertEquals(WirelessTunnel.HANDSHAKE_PAIRING_CLOSED, expected.status);
			} finally {
				c2sOut2.close();
			}
			assertNotNull(sf.get());
		} finally {
			exec2.shutdownNow();
		}
	}

	@Test
	public void formatAndNormalizePairingCode() {
		assertEquals("490 501", WirelessTunnel.formatPairingCode("490501"));
		assertEquals("490501", WirelessTunnel.normalizePairingCode(" 490-501 "));
	}
}
