package net.pp3345.ykdroid.wireless;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.Closeable;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Authenticated, end-to-end encrypted framed tunnel (YKUSBIP2) for wireless USB/IP transport
 * over Wi-Fi TCP or Bluetooth Classic RFCOMM.
 *
 * Supports two authentication modes:
 * - {@link #AUTH_MODE_CODE} (0x01): one-time 6-digit pairing code to pair a new PC
 * - {@link #AUTH_MODE_PERSISTENT} (0x02): 256-bit persistent per-PC key for zero-PIN auto-reconnect
 *
 * Handshake:
 * - Client -> Server: "YKUSBIP2"(8) || authMode(1) || clientId(16) || clientP256Pub(65) || clientNonce(32)
 * - Server -> Client: "YKUSBIP2"(8) || status(1)
 *     If status == 0: || serverP256Pub(65) || serverNonce(32) || serverAuth(32)
 * - Client -> Server (if status == 0): clientAuth(32)
 */
public final class WirelessTunnel implements Closeable {
	public static final int AUTH_MODE_CODE = 0x01;
	public static final int AUTH_MODE_PERSISTENT = 0x02;

	public static final int HANDSHAKE_OK = 0x00;
	public static final int HANDSHAKE_PAIRING_CLOSED = 0x01;
	public static final int HANDSHAKE_UNKNOWN_CLIENT = 0x02;

	public static final int TYPE_ATTACH = 0x01;
	public static final int TYPE_ATTACHED = 0x02;
	public static final int TYPE_DETACH = 0x03;
	public static final int TYPE_USBIP = 0x04;
	public static final int TYPE_PING = 0x05;
	public static final int TYPE_PONG = 0x06;
	public static final int TYPE_PAIR_GRANT = 0x07;
	public static final int TYPE_CLIENT_INFO = 0x08;

	public static final int MAX_PAYLOAD_SIZE = 65535;
	public static final int CLIENT_ID_LEN = 16;

	static final byte[] MAGIC = "YKUSBIP2".getBytes(StandardCharsets.US_ASCII);
	private static final int PUB_KEY_LEN = 65;
	private static final int NONCE_LEN = 32;
	private static final int AUTH_LEN = 32;
	private static final int GCM_TAG_LEN = 16;

	private static final byte[] INFO_C2S = "ykdroid-usbip-c2s".getBytes(StandardCharsets.US_ASCII);
	private static final byte[] INFO_S2C = "ykdroid-usbip-s2c".getBytes(StandardCharsets.US_ASCII);
	private static final byte[] INFO_SRV_AUTH = "ykdroid-usbip-srv-auth".getBytes(StandardCharsets.US_ASCII);
	private static final byte[] INFO_CLI_AUTH = "ykdroid-usbip-cli-auth".getBytes(StandardCharsets.US_ASCII);

	private static final BigInteger P256_P = new BigInteger(
			"ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16);
	private static final BigInteger P256_B = new BigInteger(
			"5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16);
	private static final BigInteger THREE = BigInteger.valueOf(3);

	public static final class AuthenticationException extends IOException {
		public final int status;

		public AuthenticationException(String message) {
			this(message, -1);
		}

		public AuthenticationException(String message, int status) {
			super(message);
			this.status = status;
		}
	}

	public interface ServerSecretResolver {
		/**
		 * Resolves the expected authentication secret for the incoming handshake.
		 * Return null to reject immediately (status will be PAIRING_CLOSED or UNKNOWN_CLIENT).
		 */
		byte[] resolveSecret(int authMode, byte[] clientId);
	}

	public static final class ServerHandshake {
		public final WirelessTunnel tunnel;
		public final int authMode;
		public final byte[] clientId;

		ServerHandshake(WirelessTunnel tunnel, int authMode, byte[] clientId) {
			this.tunnel = tunnel;
			this.authMode = authMode;
			this.clientId = clientId;
		}
	}

	public static final class Frame {
		public final int type;
		public final byte[] payload;

		public Frame(int type, byte[] payload) {
			this.type = type;
			this.payload = payload;
		}
	}

	private final DataInputStream in;
	private final DataOutputStream out;
	private final byte[] sendKey;
	private final byte[] recvKey;
	private final Object readLock = new Object();
	private final Object writeLock = new Object();
	private long sendSeq;
	private long recvSeq;
	private volatile boolean closed;

	private WirelessTunnel(DataInputStream in, DataOutputStream out, byte[] sendKey, byte[] recvKey) {
		this.in = in;
		this.out = out;
		this.sendKey = sendKey;
		this.recvKey = recvKey;
	}

	public static String generatePairingCode(SecureRandom random) {
		int value = random.nextInt(1_000_000);
		return String.format(java.util.Locale.US, "%06d", value);
	}

	public static String formatPairingCode(String code) {
		String normalized = normalizePairingCode(code);
		if (normalized.length() == 6) {
			return normalized.substring(0, 3) + " " + normalized.substring(3);
		}
		return normalized;
	}

	public static String normalizePairingCode(String code) {
		if (code == null) return "";
		StringBuilder sb = new StringBuilder(code.length());
		for (int i = 0; i < code.length(); i++) {
			char c = code.charAt(i);
			if (!Character.isWhitespace(c) && c != '-') sb.append(c);
		}
		return sb.toString();
	}

	public static ServerHandshake acceptServer(InputStream rawIn, OutputStream rawOut,
	                                           ServerSecretResolver resolver, SecureRandom random) throws IOException {
		DataInputStream in = new DataInputStream(new BufferedInputStream(rawIn, 8192));
		DataOutputStream out = new DataOutputStream(new BufferedOutputStream(rawOut, 8192));

		byte[] clientMagic = new byte[MAGIC.length];
		in.readFully(clientMagic);
		if (!MessageDigest.isEqual(clientMagic, MAGIC)) {
			throw new AuthenticationException("Unsupported wireless USB protocol header");
		}
		int authMode = in.readUnsignedByte();
		byte[] clientId = new byte[CLIENT_ID_LEN];
		byte[] clientPub = new byte[PUB_KEY_LEN];
		byte[] clientNonce = new byte[NONCE_LEN];
		in.readFully(clientId);
		in.readFully(clientPub);
		in.readFully(clientNonce);

		if (authMode != AUTH_MODE_CODE && authMode != AUTH_MODE_PERSISTENT) {
			sendStatusOnly(out, HANDSHAKE_PAIRING_CLOSED);
			throw new AuthenticationException("Unsupported authentication mode: " + authMode);
		}

		byte[] authSecret = resolver.resolveSecret(authMode, clientId.clone());
		if (authSecret == null || authSecret.length == 0) {
			int rejectStatus = authMode == AUTH_MODE_PERSISTENT
					? HANDSHAKE_UNKNOWN_CLIENT : HANDSHAKE_PAIRING_CLOSED;
			sendStatusOnly(out, rejectStatus);
			throw new AuthenticationException(
					rejectStatus == HANDSHAKE_UNKNOWN_CLIENT ? "Unknown paired PC" : "Pairing mode is closed",
					rejectStatus);
		}

		byte[] serverNonce = new byte[NONCE_LEN];
		random.nextBytes(serverNonce);

		KeyMaterial keys = null;
		try {
			KeyPair serverPair = generateP256();
			byte[] serverPub = uncompressed(serverPair.getPublic());
			PublicKey peerKey = parseP256(clientPub);
			byte[] shared = ecdh(serverPair, peerKey);
			try {
				keys = deriveKeys(shared, authSecret, authMode, clientId, clientPub, clientNonce, serverPub, serverNonce);
			} finally {
				wipe(shared);
			}

			out.write(MAGIC);
			out.writeByte(HANDSHAKE_OK);
			out.write(serverPub);
			out.write(serverNonce);
			out.write(keys.serverAuth);
			out.flush();

			byte[] receivedClientAuth = new byte[AUTH_LEN];
			in.readFully(receivedClientAuth);
			if (!MessageDigest.isEqual(receivedClientAuth, keys.clientAuth)) {
				throw new AuthenticationException("Invalid credentials");
			}

			byte[] sendKey = keys.s2cKey;
			byte[] recvKey = keys.c2sKey;
			keys.s2cKey = null;
			keys.c2sKey = null;
			return new ServerHandshake(new WirelessTunnel(in, out, sendKey, recvKey), authMode, clientId);
		} catch (GeneralSecurityException e) {
			throw new AuthenticationException("Handshake cryptographic failure: " + e.getMessage());
		} finally {
			wipe(authSecret);
			if (keys != null) keys.wipeAll();
		}
	}

	public static WirelessTunnel connectClientWithCode(InputStream rawIn, OutputStream rawOut,
	                                                   byte[] clientId, String pairingCode,
	                                                   SecureRandom random) throws IOException {
		String normalized = normalizePairingCode(pairingCode);
		if (normalized.isEmpty()) throw new IllegalArgumentException("Pairing code must not be empty");
		byte[] secret = normalized.getBytes(StandardCharsets.UTF_8);
		try {
			return connectClient(rawIn, rawOut, AUTH_MODE_CODE, clientId, secret, random);
		} finally {
			wipe(secret);
		}
	}

	public static WirelessTunnel connectClientWithKey(InputStream rawIn, OutputStream rawOut,
	                                                  byte[] clientId, byte[] persistentKey,
	                                                  SecureRandom random) throws IOException {
		if (persistentKey == null || persistentKey.length != WirelessPairStore.PAIR_KEY_LEN) {
			throw new IllegalArgumentException("Invalid persistent key length");
		}
		return connectClient(rawIn, rawOut, AUTH_MODE_PERSISTENT, clientId, persistentKey, random);
	}

	private static WirelessTunnel connectClient(InputStream rawIn, OutputStream rawOut,
	                                            int authMode, byte[] clientId, byte[] authSecret,
	                                            SecureRandom random) throws IOException {
		if (clientId == null || clientId.length != CLIENT_ID_LEN) {
			throw new IllegalArgumentException("Invalid clientId length");
		}
		DataInputStream in = new DataInputStream(new BufferedInputStream(rawIn, 8192));
		DataOutputStream out = new DataOutputStream(new BufferedOutputStream(rawOut, 8192));

		byte[] clientNonce = new byte[NONCE_LEN];
		random.nextBytes(clientNonce);

		KeyMaterial keys = null;
		try {
			KeyPair clientPair = generateP256();
			byte[] clientPub = uncompressed(clientPair.getPublic());

			out.write(MAGIC);
			out.writeByte(authMode);
			out.write(clientId);
			out.write(clientPub);
			out.write(clientNonce);
			out.flush();

			byte[] serverMagic = new byte[MAGIC.length];
			in.readFully(serverMagic);
			if (!MessageDigest.isEqual(serverMagic, MAGIC)) {
				throw new AuthenticationException("Unsupported server protocol header");
			}
			int status = in.readUnsignedByte();
			if (status != HANDSHAKE_OK) {
				throw new AuthenticationException(
						status == HANDSHAKE_UNKNOWN_CLIENT ? "Phone does not recognize this paired PC"
								: "Pairing mode is not open on the phone", status);
			}
			byte[] serverPub = new byte[PUB_KEY_LEN];
			byte[] serverNonce = new byte[NONCE_LEN];
			byte[] receivedServerAuth = new byte[AUTH_LEN];
			in.readFully(serverPub);
			in.readFully(serverNonce);
			in.readFully(receivedServerAuth);

			PublicKey peerKey = parseP256(serverPub);
			byte[] shared = ecdh(clientPair, peerKey);
			try {
				keys = deriveKeys(shared, authSecret, authMode, clientId, clientPub, clientNonce, serverPub, serverNonce);
			} finally {
				wipe(shared);
			}

			if (!MessageDigest.isEqual(receivedServerAuth, keys.serverAuth)) {
				throw new AuthenticationException("Invalid pairing code or key");
			}

			out.write(keys.clientAuth);
			out.flush();

			byte[] sendKey = keys.c2sKey;
			byte[] recvKey = keys.s2cKey;
			keys.c2sKey = null;
			keys.s2cKey = null;
			return new WirelessTunnel(in, out, sendKey, recvKey);
		} catch (GeneralSecurityException e) {
			throw new AuthenticationException("Handshake cryptographic failure: " + e.getMessage());
		} finally {
			if (keys != null) keys.wipeAll();
		}
	}

	private static void sendStatusOnly(DataOutputStream out, int status) throws IOException {
		out.write(MAGIC);
		out.writeByte(status);
		out.flush();
	}

	public void writeFrame(int type, byte[] payload) throws IOException {
		byte[] body = payload == null ? new byte[0] : payload;
		if (body.length > MAX_PAYLOAD_SIZE) {
			throw new IOException("Tunnel frame exceeds maximum size");
		}
		synchronized (writeLock) {
			if (closed) throw new IOException("Tunnel closed");
			if (sendSeq == Long.MAX_VALUE) throw new IOException("Tunnel sequence exhausted");
			long seq = sendSeq++;
			byte[] plaintext = new byte[1 + body.length];
			plaintext[0] = (byte) (type & 0xff);
			System.arraycopy(body, 0, plaintext, 1, body.length);
			try {
				byte[] ciphertext = aesGcm(true, sendKey, seqNonce(seq), seqAad(seq), plaintext);
				byte[] frame = new byte[4 + ciphertext.length];
				frame[0] = (byte) (ciphertext.length >>> 24);
				frame[1] = (byte) (ciphertext.length >>> 16);
				frame[2] = (byte) (ciphertext.length >>> 8);
				frame[3] = (byte) ciphertext.length;
				System.arraycopy(ciphertext, 0, frame, 4, ciphertext.length);
				out.write(frame);
				out.flush();
			} catch (GeneralSecurityException e) {
				throw new IOException("Tunnel encryption failed", e);
			} finally {
				wipe(plaintext);
			}
		}
	}

	public Frame readFrame() throws IOException {
		synchronized (readLock) {
			if (closed) throw new EOFException("Tunnel closed");
			if (recvSeq == Long.MAX_VALUE) throw new IOException("Tunnel sequence exhausted");
			int cipherLen = in.readInt();
			if (cipherLen < 1 + GCM_TAG_LEN || cipherLen > 1 + MAX_PAYLOAD_SIZE + GCM_TAG_LEN) {
				throw new IOException("Invalid tunnel frame length: " + cipherLen);
			}
			byte[] ciphertext = new byte[cipherLen];
			in.readFully(ciphertext);
			long seq = recvSeq++;
			byte[] plaintext;
			try {
				plaintext = aesGcm(false, recvKey, seqNonce(seq), seqAad(seq), ciphertext);
			} catch (GeneralSecurityException e) {
				throw new AuthenticationException("Tunnel frame authentication failed");
			}
			int type = plaintext[0] & 0xff;
			byte[] payload = Arrays.copyOfRange(plaintext, 1, plaintext.length);
			wipe(plaintext);
			return new Frame(type, payload);
		}
	}

	@Override
	public void close() {
		closed = true;
		try { in.close(); } catch (IOException ignored) { }
		try { out.close(); } catch (IOException ignored) { }
		synchronized (writeLock) { wipe(sendKey); }
		synchronized (readLock) { wipe(recvKey); }
	}

	private static final class KeyMaterial {
		byte[] c2sKey;
		byte[] s2cKey;
		byte[] serverAuth;
		byte[] clientAuth;

		void wipeAll() {
			wipe(c2sKey);
			wipe(s2cKey);
			wipe(serverAuth);
			wipe(clientAuth);
		}
	}

	static KeyMaterial deriveKeys(byte[] shared, byte[] authSecret, int authMode, byte[] clientId,
	                              byte[] clientPub, byte[] clientNonce,
	                              byte[] serverPub, byte[] serverNonce) throws GeneralSecurityException {
		byte[] transcript = new byte[MAGIC.length + 1 + CLIENT_ID_LEN + PUB_KEY_LEN + NONCE_LEN + PUB_KEY_LEN + NONCE_LEN];
		int pos = 0;
		System.arraycopy(MAGIC, 0, transcript, pos, MAGIC.length); pos += MAGIC.length;
		transcript[pos++] = (byte) authMode;
		System.arraycopy(clientId, 0, transcript, pos, CLIENT_ID_LEN); pos += CLIENT_ID_LEN;
		System.arraycopy(clientPub, 0, transcript, pos, PUB_KEY_LEN); pos += PUB_KEY_LEN;
		System.arraycopy(clientNonce, 0, transcript, pos, NONCE_LEN); pos += NONCE_LEN;
		System.arraycopy(serverPub, 0, transcript, pos, PUB_KEY_LEN); pos += PUB_KEY_LEN;
		System.arraycopy(serverNonce, 0, transcript, pos, NONCE_LEN);

		byte[] salt = MessageDigest.getInstance("SHA-256").digest(transcript);
		byte[] ikm = new byte[shared.length + authSecret.length];
		System.arraycopy(shared, 0, ikm, 0, shared.length);
		System.arraycopy(authSecret, 0, ikm, shared.length, authSecret.length);
		byte[] prk = null;
		try {
			prk = hmacSha256(salt, ikm);
			KeyMaterial km = new KeyMaterial();
			km.c2sKey = hkdfExpand(prk, INFO_C2S, 32);
			km.s2cKey = hkdfExpand(prk, INFO_S2C, 32);
			km.serverAuth = hkdfExpand(prk, INFO_SRV_AUTH, 32);
			km.clientAuth = hkdfExpand(prk, INFO_CLI_AUTH, 32);
			return km;
		} finally {
			wipe(ikm);
			wipe(prk);
		}
	}

	private static byte[] hkdfExpand(byte[] prk, byte[] info, int length) throws GeneralSecurityException {
		byte[] result = new byte[length];
		byte[] previous = new byte[0];
		int offset = 0;
		try {
			for (int block = 1; offset < length; block++) {
				byte[] input = new byte[previous.length + info.length + 1];
				System.arraycopy(previous, 0, input, 0, previous.length);
				System.arraycopy(info, 0, input, previous.length, info.length);
				input[input.length - 1] = (byte) block;
				byte[] next = hmacSha256(prk, input);
				wipe(input);
				wipe(previous);
				previous = next;
				int count = Math.min(32, length - offset);
				System.arraycopy(previous, 0, result, offset, count);
				offset += count;
			}
			return result;
		} finally {
			wipe(previous);
		}
	}

	private static byte[] hmacSha256(byte[] key, byte[] input) throws GeneralSecurityException {
		Mac mac = Mac.getInstance("HmacSHA256");
		mac.init(new SecretKeySpec(key, "HmacSHA256"));
		return mac.doFinal(input);
	}

	private static byte[] seqNonce(long seq) {
		byte[] nonce = new byte[12];
		putLongBE(nonce, 4, seq);
		return nonce;
	}

	private static byte[] seqAad(long seq) {
		byte[] aad = new byte[8];
		putLongBE(aad, 0, seq);
		return aad;
	}

	private static void putLongBE(byte[] out, int off, long v) {
		out[off] = (byte) (v >>> 56);
		out[off + 1] = (byte) (v >>> 48);
		out[off + 2] = (byte) (v >>> 40);
		out[off + 3] = (byte) (v >>> 32);
		out[off + 4] = (byte) (v >>> 24);
		out[off + 5] = (byte) (v >>> 16);
		out[off + 6] = (byte) (v >>> 8);
		out[off + 7] = (byte) v;
	}

	private static byte[] aesGcm(boolean encrypt, byte[] key, byte[] nonce, byte[] aad, byte[] input)
			throws GeneralSecurityException {
		Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
		cipher.init(encrypt ? Cipher.ENCRYPT_MODE : Cipher.DECRYPT_MODE,
				new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
		cipher.updateAAD(aad);
		return cipher.doFinal(input);
	}

	private static KeyPair generateP256() throws GeneralSecurityException {
		KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
		generator.initialize(new ECGenParameterSpec("secp256r1"));
		return generator.generateKeyPair();
	}

	private static PublicKey parseP256(byte[] encoded) throws GeneralSecurityException {
		if (encoded == null || encoded.length != PUB_KEY_LEN || encoded[0] != 4) {
			throw new GeneralSecurityException("Invalid P-256 public key encoding");
		}
		BigInteger x = new BigInteger(1, Arrays.copyOfRange(encoded, 1, 33));
		BigInteger y = new BigInteger(1, Arrays.copyOfRange(encoded, 33, 65));
		if (x.compareTo(P256_P) >= 0 || y.compareTo(P256_P) >= 0) {
			throw new GeneralSecurityException("P-256 coordinate out of range");
		}
		BigInteger rhs = x.modPow(THREE, P256_P).subtract(x.multiply(THREE)).add(P256_B).mod(P256_P);
		if (!y.multiply(y).mod(P256_P).equals(rhs)) {
			throw new GeneralSecurityException("P-256 point is not on the curve");
		}
		AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
		parameters.init(new ECGenParameterSpec("secp256r1"));
		ECParameterSpec curve = parameters.getParameterSpec(ECParameterSpec.class);
		return KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(new ECPoint(x, y), curve));
	}

	private static byte[] uncompressed(PublicKey publicKey) {
		ECPoint point = ((ECPublicKey) publicKey).getW();
		byte[] encoded = new byte[PUB_KEY_LEN];
		encoded[0] = 4;
		fixedCoordinate(point.getAffineX(), encoded, 1);
		fixedCoordinate(point.getAffineY(), encoded, 33);
		return encoded;
	}

	private static void fixedCoordinate(BigInteger coordinate, byte[] output, int offset) {
		byte[] value = coordinate.toByteArray();
		int source = Math.max(0, value.length - 32);
		System.arraycopy(value, source, output, offset + 32 - (value.length - source), value.length - source);
	}

	private static byte[] ecdh(KeyPair ours, PublicKey peer) throws GeneralSecurityException {
		KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
		agreement.init(ours.getPrivate());
		agreement.doPhase(peer, true);
		byte[] secret = agreement.generateSecret();
		if (secret.length != 32) {
			wipe(secret);
			throw new GeneralSecurityException("Unexpected P-256 shared secret length");
		}
		return secret;
	}

	private static void wipe(byte[] bytes) {
		if (bytes != null) Arrays.fill(bytes, (byte) 0);
	}
}
