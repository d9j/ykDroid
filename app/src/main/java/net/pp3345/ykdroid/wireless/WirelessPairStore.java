package net.pp3345.ykdroid.wireless;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Persistent store of paired Windows bridge clients for zero-PIN automatic reconnection.
 * Keys authorize only the encrypted USB transport link; passkey operations still require
 * an unlocked vault and fresh Android screen-lock approval.
 */
public final class WirelessPairStore {
	public static final int DEVICE_ID_LEN = 16;
	public static final int CLIENT_ID_LEN = 16;
	public static final int PAIR_KEY_LEN = 32;
	private static final int MAX_PEERS = 16;

	public static final class PairedPeer {
		public final String clientIdHex;
		public final String name;
		public final long pairedAtMs;

		PairedPeer(String clientIdHex, String name, long pairedAtMs) {
			this.clientIdHex = clientIdHex;
			this.name = name;
			this.pairedAtMs = pairedAtMs;
		}
	}

	private static final class Entry {
		final String clientIdHex;
		final byte[] key;
		final long pairedAtMs;
		String name;

		Entry(String clientIdHex, byte[] key, String name, long pairedAtMs) {
			this.clientIdHex = clientIdHex;
			this.key = key;
			this.name = sanitizeName(name);
			this.pairedAtMs = pairedAtMs;
		}
	}

	private final File file;
	private final SecureRandom random;
	private final Map<String, Entry> peers = new LinkedHashMap<>();
	private byte[] deviceId;

	public WirelessPairStore(File file) {
		this(file, new SecureRandom());
	}

	public WirelessPairStore(File file, SecureRandom random) {
		this.file = file;
		this.random = random;
		load();
	}

	public synchronized byte[] getDeviceId() {
		if (deviceId == null) {
			deviceId = new byte[DEVICE_ID_LEN];
			random.nextBytes(deviceId);
			saveQuietly();
		}
		return deviceId.clone();
	}

	public synchronized String getDeviceIdHex() {
		return toHex(getDeviceId());
	}

	public synchronized boolean hasPairedPeers() {
		return !peers.isEmpty();
	}

	public synchronized List<PairedPeer> listPeers() {
		List<PairedPeer> result = new ArrayList<>(peers.size());
		for (Entry e : peers.values()) {
			result.add(new PairedPeer(e.clientIdHex, e.name, e.pairedAtMs));
		}
		return Collections.unmodifiableList(result);
	}

	public synchronized byte[] lookupKey(byte[] clientId) {
		if (clientId == null || clientId.length != CLIENT_ID_LEN) return null;
		Entry entry = peers.get(toHex(clientId));
		return entry == null ? null : entry.key.clone();
	}

	public synchronized String lookupName(byte[] clientId) {
		if (clientId == null || clientId.length != CLIENT_ID_LEN) return null;
		Entry entry = peers.get(toHex(clientId));
		return entry == null ? null : entry.name;
	}

	public synchronized byte[] registerPeer(byte[] clientId, String name) throws IOException {
		if (clientId == null || clientId.length != CLIENT_ID_LEN) {
			throw new IllegalArgumentException("Invalid client ID length");
		}
		if (deviceId == null) {
			deviceId = new byte[DEVICE_ID_LEN];
			random.nextBytes(deviceId);
		}
		String hex = toHex(clientId);
		byte[] key = new byte[PAIR_KEY_LEN];
		random.nextBytes(key);

		Entry old = peers.remove(hex);
		if (old != null) Arrays.fill(old.key, (byte) 0);
		while (peers.size() >= MAX_PEERS) {
			String oldest = peers.keySet().iterator().next();
			Entry evicted = peers.remove(oldest);
			if (evicted != null) Arrays.fill(evicted.key, (byte) 0);
		}
		peers.put(hex, new Entry(hex, key.clone(), name, System.currentTimeMillis()));
		save();
		return key;
	}

	public synchronized void updatePeerName(byte[] clientId, String name) {
		if (clientId == null || clientId.length != CLIENT_ID_LEN) return;
		Entry entry = peers.get(toHex(clientId));
		if (entry != null) {
			String clean = sanitizeName(name);
			if (!clean.equals(entry.name)) {
				entry.name = clean;
				saveQuietly();
			}
		}
	}

	public synchronized void clearPeers() throws IOException {
		for (Entry e : peers.values()) Arrays.fill(e.key, (byte) 0);
		peers.clear();
		save();
	}

	private void load() {
		if (file == null || !file.isFile()) return;
		try (BufferedReader reader = new BufferedReader(
				new InputStreamReader(new FileInputStream(file), StandardCharsets.UTF_8))) {
			String line;
			while ((line = reader.readLine()) != null) {
				if (line.startsWith("deviceId=")) {
					byte[] parsed = fromHex(line.substring("deviceId=".length()).trim());
					if (parsed != null && parsed.length == DEVICE_ID_LEN) {
						deviceId = parsed;
					}
				} else if (line.startsWith("peer=")) {
					String rest = line.substring("peer=".length());
					String[] parts = rest.split("\\|", 4);
					if (parts.length == 4) {
						byte[] id = fromHex(parts[0]);
						byte[] key = fromHex(parts[1]);
						if (id != null && id.length == CLIENT_ID_LEN && key != null && key.length == PAIR_KEY_LEN) {
							long ts = 0;
							try { ts = Long.parseLong(parts[2]); } catch (NumberFormatException ignored) { }
							String hex = toHex(id);
							peers.put(hex, new Entry(hex, key, parts[3], ts));
						}
					}
				}
			}
		} catch (IOException ignored) { }
	}

	private void saveQuietly() {
		try { save(); } catch (IOException ignored) { }
	}

	private void save() throws IOException {
		if (file == null) return;
		File parent = file.getParentFile();
		if (parent != null && !parent.exists()) parent.mkdirs();
		File temp = new File(file.getAbsolutePath() + ".tmp");
		try (OutputStreamWriter writer = new OutputStreamWriter(
				new FileOutputStream(temp), StandardCharsets.UTF_8)) {
			if (deviceId != null) {
				writer.write("deviceId=" + toHex(deviceId) + "\n");
			}
			for (Entry e : peers.values()) {
				writer.write("peer=" + e.clientIdHex + "|" + toHex(e.key) + "|" + e.pairedAtMs + "|" + e.name + "\n");
			}
			writer.flush();
		}
		temp.setReadable(false, false);
		temp.setReadable(true, true);
		temp.setWritable(false, false);
		temp.setWritable(true, true);
		if (!temp.renameTo(file)) {
			if (file.exists()) file.delete();
			if (!temp.renameTo(file)) {
				temp.delete();
				throw new IOException("Cannot commit paired PC store");
			}
		}
	}

	private static String sanitizeName(String raw) {
		if (raw == null) return "Windows PC";
		StringBuilder sb = new StringBuilder();
		for (int i = 0; i < raw.length() && sb.length() < 48; i++) {
			char c = raw.charAt(i);
			if (c >= 32 && c < 127 && c != '|' && c != '\r' && c != '\n') sb.append(c);
		}
		String out = sb.toString().trim();
		return out.isEmpty() ? "Windows PC" : out;
	}

	public static String toHex(byte[] bytes) {
		StringBuilder sb = new StringBuilder(bytes.length * 2);
		for (byte b : bytes) {
			sb.append(String.format(Locale.US, "%02x", b & 0xff));
		}
		return sb.toString();
	}

	public static byte[] fromHex(String hex) {
		if (hex == null || (hex.length() & 1) != 0) return null;
		int len = hex.length() / 2;
		byte[] out = new byte[len];
		for (int i = 0; i < len; i++) {
			int hi = Character.digit(hex.charAt(i * 2), 16);
			int lo = Character.digit(hex.charAt(i * 2 + 1), 16);
			if (hi < 0 || lo < 0) return null;
			out[i] = (byte) ((hi << 4) | lo);
		}
		return out;
	}
}
