package net.pp3345.ykdroid.wireless;

import android.Manifest;
import android.annotation.SuppressLint;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothManager;
import android.bluetooth.BluetoothServerSocket;
import android.bluetooth.BluetoothSocket;
import android.content.Context;
import android.content.pm.PackageManager;
import android.net.nsd.NsdManager;
import android.net.nsd.NsdServiceInfo;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.util.Log;

import net.pp3345.ykdroid.BuildConfig;

import java.io.Closeable;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.MulticastSocket;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Dual-transport (Wi-Fi TCP + Bluetooth Classic RFCOMM) encrypted server with automatic
 * Wi-Fi UDP/mDNS discovery and persistent per-PC pairing (zero IP/port/PIN after first pair).
 */
public final class WirelessUsbServer implements Closeable {
	public static final int DEFAULT_TCP_PORT = 32400;
	public static final int DISCOVERY_UDP_PORT = 32401;
	public static final String DISCOVERY_MULTICAST_GROUP = "239.255.79.75";
	public static final String DISCOVERY_PROBE_PREFIX = "YKDROID_DISCOVER_V1";
	public static final String DISCOVERY_ANNOUNCE_PREFIX = "YKDROID_ANNOUNCE_V1";
	public static final String NSD_SERVICE_TYPE = "_ykdroid-usb._tcp.";
	public static final String BLUETOOTH_SERVICE_NAME = "ykDroid USB Key";
	public static final UUID BLUETOOTH_SERVICE_UUID =
			UUID.fromString("e7d3b420-8a19-4c5e-9f21-796b44726f69");

	private static final String TAG = "ykDroidWirelessUsb";
	private static final int MAX_FAILED_AUTH_ATTEMPTS = 5;
	private static final int WIFI_HANDSHAKE_TIMEOUT_MS = 10_000;
	private static final int WIFI_IDLE_TIMEOUT_MS = 35_000;
	private static final long PAIRING_WINDOW_MS = 180_000; // 3 minutes

	public enum Transport {
		WIFI,
		BLUETOOTH
	}

	public interface Listener {
		void onListening(String wifiEndpoint, boolean bluetoothListening, String bluetoothStatus,
		                 boolean pairingOpen, String pairingCode, int pairedCount);
		void onPairingStateChanged(boolean pairingOpen, String pairingCode, int pairedCount);
		void onClientConnected(Transport transport, String peerLabel, boolean newlyPaired);
		void onUsbAttached(Transport transport);
		void onUsbDetached();
		void onClientDisconnected(String reason);
		void onFidoOutReport(byte[] report);
		void onOtpSetReport(byte[] report);
		byte[] onOtpGetReport();
	}

	private final Context context;
	private final Listener listener;
	private final WirelessPairStore pairStore;
	private final SecureRandom random = new SecureRandom();
	private final AtomicBoolean closed = new AtomicBoolean();
	private final AtomicInteger failedAuthCount = new AtomicInteger();
	private final AtomicReference<String> pairingCode = new AtomicReference<>();
	private volatile long pairingExpiresAtMs;
	private final AtomicReference<ActiveClient> activeClient = new AtomicReference<>();
	private final UsbIpYubiKeyDevice usbDevice;

	private volatile ServerSocket tcpServer;
	private volatile BluetoothServerSocket btServer;
	private volatile MulticastSocket udpDiscovery;
	private volatile WifiManager.MulticastLock multicastLock;
	private volatile NsdManager nsdManager;
	private volatile NsdManager.RegistrationListener nsdListener;
	private volatile int boundTcpPort;

	private Thread tcpAcceptThread;
	private Thread btAcceptThread;
	private Thread udpDiscoveryThread;

	private static final class OutboundFrame {
		final int type;
		final byte[] payload;

		OutboundFrame(int type, byte[] payload) {
			this.type = type;
			this.payload = payload;
		}
	}

	private static final class ActiveClient implements Closeable {
		private static final OutboundFrame POISON = new OutboundFrame(-1, null);
		final Transport transport;
		final WirelessTunnel tunnel;
		final Closeable rawConnection;
		final byte[] clientId;
		final BlockingQueue<OutboundFrame> txQueue = new LinkedBlockingQueue<>(512);
		final AtomicBoolean clientClosed = new AtomicBoolean();
		final Thread txThread;

		ActiveClient(Transport transport, WirelessTunnel tunnel, Closeable rawConnection, byte[] clientId) {
			this.transport = transport;
			this.tunnel = tunnel;
			this.rawConnection = rawConnection;
			this.clientId = clientId.clone();
			this.txThread = new Thread(this::txLoop, "ykdroid-wireless-tx");
			this.txThread.setDaemon(true);
			this.txThread.start();
		}

		void enqueue(int type, byte[] payload) throws IOException {
			if (clientClosed.get()) throw new IOException("Wireless USB client closed");
			byte[] copy = payload == null ? null : payload.clone();
			if (!txQueue.offer(new OutboundFrame(type, copy))) {
				close();
				throw new IOException("Wireless USB outbound queue full");
			}
		}

		private void txLoop() {
			try {
				while (!clientClosed.get()) {
					OutboundFrame frame = txQueue.take();
					if (frame == POISON) break;
					try {
						tunnel.writeFrame(frame.type, frame.payload);
					} finally {
						if (frame.payload != null) Arrays.fill(frame.payload, (byte) 0);
					}
				}
			} catch (InterruptedException e) {
				Thread.currentThread().interrupt();
			} catch (IOException e) {
				if (!clientClosed.get() && BuildConfig.DEBUG) {
					Log.d(TAG, "Wireless TX closed: " + e.getMessage());
				}
				close();
			}
		}

		@Override
		public void close() {
			if (!clientClosed.compareAndSet(false, true)) return;
			txQueue.clear();
			txQueue.offer(POISON);
			txThread.interrupt();
			tunnel.close();
			try { rawConnection.close(); } catch (IOException ignored) { }
		}
	}

	public WirelessUsbServer(Context context, Listener listener) {
		this.context = context.getApplicationContext();
		this.listener = listener;
		this.pairStore = new WirelessPairStore(
				new File(this.context.getNoBackupFilesDir(), "wireless_usb_pairs.dat"), random);
		if (!pairStore.hasPairedPeers()) {
			// First-time setup: open pairing immediately so the user can pair their first PC.
			pairingCode.set(WirelessTunnel.generatePairingCode(random));
			pairingExpiresAtMs = Long.MAX_VALUE;
		}
		this.usbDevice = new UsbIpYubiKeyDevice(new UsbIpYubiKeyDevice.Listener() {
			@Override
			public void onSendUsbIpReply(byte[] packet) throws IOException {
				ActiveClient client = activeClient.get();
				if (client == null || closed.get()) throw new IOException("No active wireless USB client");
				client.enqueue(WirelessTunnel.TYPE_USBIP, packet);
			}

			@Override
			public void onFidoOutReport(byte[] report) {
				listener.onFidoOutReport(report);
			}

			@Override
			public void onOtpSetReport(byte[] report) {
				listener.onOtpSetReport(report);
			}

			@Override
			public byte[] onOtpGetReport() {
				return listener.onOtpGetReport();
			}
		});
	}

	public WirelessPairStore getPairStore() {
		return pairStore;
	}

	public boolean isPairingOpen() {
		String code = pairingCode.get();
		if (code == null || code.isEmpty()) return false;
		if (!pairStore.hasPairedPeers()) return true;
		return System.currentTimeMillis() < pairingExpiresAtMs;
	}

	public String getPairingCode() {
		return isPairingOpen() ? pairingCode.get() : null;
	}

	public void openPairingWindow() {
		String code = WirelessTunnel.generatePairingCode(random);
		pairingCode.set(code);
		pairingExpiresAtMs = System.currentTimeMillis() + PAIRING_WINDOW_MS;
		failedAuthCount.set(0);
		listener.onPairingStateChanged(true, code, pairStore.listPeers().size());
	}

	public void closePairingWindow() {
		if (!pairStore.hasPairedPeers()) return;
		pairingCode.set(null);
		pairingExpiresAtMs = 0;
		listener.onPairingStateChanged(false, null, pairStore.listPeers().size());
	}

	public void clearPairedPeers() {
		try {
			pairStore.clearPeers();
		} catch (IOException ignored) { }
		ActiveClient prev = activeClient.getAndSet(null);
		if (prev != null) prev.close();
		usbDevice.reset();
		String code = WirelessTunnel.generatePairingCode(random);
		pairingCode.set(code);
		pairingExpiresAtMs = Long.MAX_VALUE;
		listener.onPairingStateChanged(true, code, 0);
	}

	public void sendFidoInReport(byte[] report) throws IOException {
		usbDevice.sendFidoInReport(report);
	}

	public void start() throws IOException {
		if (closed.get()) throw new IOException("Wireless USB server already closed");

		ServerSocket server = new ServerSocket();
		server.setReuseAddress(true);
		try {
			server.bind(new InetSocketAddress(DEFAULT_TCP_PORT));
		} catch (IOException busy) {
			server.bind(new InetSocketAddress(0));
		}
		tcpServer = server;
		boundTcpPort = server.getLocalPort();
		String wifiIp = findWifiIpv4Address();
		String wifiEndpoint = wifiIp != null ? (wifiIp + ":" + boundTcpPort) : ("port " + boundTcpPort);

		boolean btActive = false;
		String btStatus = startBluetoothListener();
		if (btStatus == null) {
			btActive = true;
			btStatus = "ready";
		}

		startUdpDiscovery();
		startNsdRegistration(boundTcpPort);

		tcpAcceptThread = new Thread(this::acceptTcpLoop, "ykdroid-wifi-usbip");
		tcpAcceptThread.setDaemon(true);
		tcpAcceptThread.start();

		if (btActive) {
			btAcceptThread = new Thread(this::acceptBluetoothLoop, "ykdroid-bt-usbip");
			btAcceptThread.setDaemon(true);
			btAcceptThread.start();
		}

		listener.onListening(wifiEndpoint, btActive, btStatus,
				isPairingOpen(), getPairingCode(), pairStore.listPeers().size());
	}

	private void startUdpDiscovery() {
		try {
			WifiManager wifi = (WifiManager) context.getSystemService(Context.WIFI_SERVICE);
			if (wifi != null) {
				try {
					WifiManager.MulticastLock lock = wifi.createMulticastLock("ykDroidWirelessDiscovery");
					lock.setReferenceCounted(false);
					lock.acquire();
					multicastLock = lock;
				} catch (SecurityException ignored) { }
			}
			MulticastSocket sock = new MulticastSocket(null);
			sock.setReuseAddress(true);
			sock.bind(new InetSocketAddress(DISCOVERY_UDP_PORT));
			try {
				InetAddress group = InetAddress.getByName(DISCOVERY_MULTICAST_GROUP);
				NetworkInterface wifiIface = findWifiNetworkInterface();
				if (wifiIface != null) {
					sock.joinGroup(new InetSocketAddress(group, DISCOVERY_UDP_PORT), wifiIface);
				} else {
					sock.joinGroup(group);
				}
			} catch (IOException ignored) {
				// Broadcast discovery still works even if multicast group join is unavailable.
			}
			udpDiscovery = sock;
			udpDiscoveryThread = new Thread(this::udpDiscoveryLoop, "ykdroid-udp-discover");
			udpDiscoveryThread.setDaemon(true);
			udpDiscoveryThread.start();
		} catch (IOException e) {
			if (BuildConfig.DEBUG) Log.w(TAG, "UDP discovery listener unavailable: " + e.getMessage());
		}
	}

	private void udpDiscoveryLoop() {
		MulticastSocket sock = udpDiscovery;
		byte[] buf = new byte[256];
		while (!closed.get() && sock != null && !sock.isClosed()) {
			try {
				DatagramPacket packet = new DatagramPacket(buf, buf.length);
				sock.receive(packet);
				String msg = new String(packet.getData(), packet.getOffset(), packet.getLength(), StandardCharsets.UTF_8).trim();
				if (!msg.startsWith(DISCOVERY_PROBE_PREFIX)) continue;

				String reply = buildDiscoveryAnnounce();
				byte[] replyBytes = reply.getBytes(StandardCharsets.UTF_8);
				DatagramPacket resp = new DatagramPacket(replyBytes, replyBytes.length, packet.getSocketAddress());
				sock.send(resp);
			} catch (IOException e) {
				if (!closed.get() && BuildConfig.DEBUG) {
					Log.d(TAG, "UDP discovery stopped: " + e.getMessage());
				}
				break;
			}
		}
	}

	private String buildDiscoveryAnnounce() {
		String model = sanitizeLabel(Build.MODEL != null && !Build.MODEL.isEmpty() ? Build.MODEL : "Android");
		return DISCOVERY_ANNOUNCE_PREFIX
				+ "|" + pairStore.getDeviceIdHex()
				+ "|" + boundTcpPort
				+ "|" + (isPairingOpen() ? "1" : "0")
				+ "|" + model;
	}

	private void startNsdRegistration(int port) {
		try {
			NsdManager manager = (NsdManager) context.getSystemService(Context.NSD_SERVICE);
			if (manager == null) return;
			NsdServiceInfo info = new NsdServiceInfo();
			info.setServiceName("ykDroid-" + pairStore.getDeviceIdHex().substring(0, 8));
			info.setServiceType(NSD_SERVICE_TYPE);
			info.setPort(port);
			NsdManager.RegistrationListener regListener = new NsdManager.RegistrationListener() {
				@Override public void onServiceRegistered(NsdServiceInfo nsdServiceInfo) { }
				@Override public void onRegistrationFailed(NsdServiceInfo serviceInfo, int errorCode) { }
				@Override public void onServiceUnregistered(NsdServiceInfo arg0) { }
				@Override public void onUnregistrationFailed(NsdServiceInfo serviceInfo, int errorCode) { }
			};
			manager.registerService(info, NsdManager.PROTOCOL_DNS_SD, regListener);
			nsdManager = manager;
			nsdListener = regListener;
		} catch (RuntimeException ignored) { }
	}

	@SuppressLint("MissingPermission")
	private String startBluetoothListener() {
		if (Build.VERSION.SDK_INT >= 31 && context.checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT)
				!= PackageManager.PERMISSION_GRANTED) {
			return "permission_needed";
		}
		BluetoothManager manager = (BluetoothManager) context.getSystemService(Context.BLUETOOTH_SERVICE);
		BluetoothAdapter adapter = manager == null ? null : manager.getAdapter();
		if (adapter == null) return "unavailable";
		if (!adapter.isEnabled()) return "disabled";
		try {
			btServer = adapter.listenUsingRfcommWithServiceRecord(BLUETOOTH_SERVICE_NAME, BLUETOOTH_SERVICE_UUID);
			return null;
		} catch (SecurityException e) {
			return "permission_needed";
		} catch (IOException e) {
			if (BuildConfig.DEBUG) Log.w(TAG, "Bluetooth RFCOMM listen failed: " + e.getMessage());
			return "error";
		}
	}

	private void acceptTcpLoop() {
		ServerSocket server = tcpServer;
		while (!closed.get() && server != null && !server.isClosed()) {
			try {
				Socket socket = server.accept();
				if (closed.get()) {
					closeQuietly(socket);
					break;
				}
				socket.setTcpNoDelay(true);
				socket.setSoTimeout(WIFI_HANDSHAKE_TIMEOUT_MS);
				final String peer = socket.getInetAddress() == null ? "Wi-Fi" : socket.getInetAddress().getHostAddress();
				Thread handler = new Thread(() -> handleConnection(
						Transport.WIFI, peer, socket, socket::getInputStream, socket::getOutputStream,
						() -> socket.setSoTimeout(WIFI_IDLE_TIMEOUT_MS)), "ykdroid-wifi-client");
				handler.setDaemon(true);
				handler.start();
			} catch (IOException e) {
				if (!closed.get() && BuildConfig.DEBUG) {
					Log.d(TAG, "TCP accept stopped: " + e.getMessage());
				}
				break;
			}
		}
	}

	@SuppressLint("MissingPermission")
	private void acceptBluetoothLoop() {
		BluetoothServerSocket server = btServer;
		while (!closed.get() && server != null) {
			try {
				BluetoothSocket socket = server.accept();
				if (closed.get()) {
					closeQuietly(socket);
					break;
				}
				String peer = "Bluetooth";
				try {
					if (socket.getRemoteDevice() != null && socket.getRemoteDevice().getName() != null) {
						peer = socket.getRemoteDevice().getName();
					}
				} catch (SecurityException ignored) { }
				final String peerLabel = peer;
				Thread handler = new Thread(() -> handleConnection(
						Transport.BLUETOOTH, peerLabel, socket, socket::getInputStream, socket::getOutputStream, null),
						"ykdroid-bt-client");
				handler.setDaemon(true);
				handler.start();
			} catch (IOException e) {
				if (!closed.get() && BuildConfig.DEBUG) {
					Log.d(TAG, "Bluetooth accept stopped: " + e.getMessage());
				}
				break;
			}
		}
	}

	private interface StreamSupplier<T> {
		T get() throws IOException;
	}

	private interface SocketTuner {
		void tune() throws IOException;
	}

	private void handleConnection(Transport transport, String peerLabel, Closeable rawConnection,
	                              StreamSupplier<InputStream> inSupplier,
	                              StreamSupplier<OutputStream> outSupplier,
	                              SocketTuner postHandshakeTuner) {
		WirelessTunnel tunnel = null;
		ActiveClient self = null;
		try {
			InputStream in = inSupplier.get();
			OutputStream out = outSupplier.get();
			WirelessTunnel.ServerHandshake hs = WirelessTunnel.acceptServer(in, out, (authMode, clientId) -> {
				if (authMode == WirelessTunnel.AUTH_MODE_PERSISTENT) {
					return pairStore.lookupKey(clientId);
				}
				if (authMode == WirelessTunnel.AUTH_MODE_CODE && isPairingOpen()) {
					String code = pairingCode.get();
					return code == null ? null : code.getBytes(StandardCharsets.UTF_8);
				}
				return null;
			}, random);
			tunnel = hs.tunnel;
			failedAuthCount.set(0);
			if (postHandshakeTuner != null) postHandshakeTuner.tune();

			self = new ActiveClient(transport, tunnel, rawConnection, hs.clientId);
			ActiveClient previous = activeClient.getAndSet(self);
			if (previous != null) previous.close();
			usbDevice.reset();

			boolean newlyPaired = false;
			String displayPeer = peerLabel;
			if (hs.authMode == WirelessTunnel.AUTH_MODE_CODE) {
				byte[] newKey = pairStore.registerPeer(hs.clientId, peerLabel);
				try {
					byte[] grant = buildPairGrant(pairStore.getDeviceId(), newKey);
					self.enqueue(WirelessTunnel.TYPE_PAIR_GRANT, grant);
					Arrays.fill(grant, (byte) 0);
				} finally {
					Arrays.fill(newKey, (byte) 0);
				}
				newlyPaired = true;
				pairingCode.set(null);
				pairingExpiresAtMs = 0;
				listener.onPairingStateChanged(false, null, pairStore.listPeers().size());
			} else {
				String savedName = pairStore.lookupName(hs.clientId);
				if (savedName != null && !savedName.isEmpty()) displayPeer = savedName;
			}

			listener.onClientConnected(transport, displayPeer, newlyPaired);

			while (!closed.get() && activeClient.get() == self) {
				WirelessTunnel.Frame frame = tunnel.readFrame();
				if (frame.type == WirelessTunnel.TYPE_PING) {
					self.enqueue(WirelessTunnel.TYPE_PONG, frame.payload);
				} else if (frame.type == WirelessTunnel.TYPE_CLIENT_INFO) {
					String name = new String(frame.payload, StandardCharsets.UTF_8).trim();
					if (!name.isEmpty()) {
						pairStore.updatePeerName(self.clientId, name);
					}
				} else if (frame.type == WirelessTunnel.TYPE_ATTACH) {
					usbDevice.reset();
					self.enqueue(WirelessTunnel.TYPE_ATTACHED, new byte[]{1}); // 1 = OTP+FIDO composite
					listener.onUsbAttached(transport);
				} else if (frame.type == WirelessTunnel.TYPE_DETACH) {
					usbDevice.reset();
					listener.onUsbDetached();
				} else if (frame.type == WirelessTunnel.TYPE_USBIP) {
					usbDevice.handleUrb(frame.payload);
				}
			}
		} catch (WirelessTunnel.AuthenticationException authError) {
			if (BuildConfig.DEBUG) Log.w(TAG, "Rejected wireless client: " + authError.getMessage());
			if (authError.status < 0 && isPairingOpen()
					&& failedAuthCount.incrementAndGet() >= MAX_FAILED_AUTH_ATTEMPTS) {
				failedAuthCount.set(0);
				String rotated = WirelessTunnel.generatePairingCode(random);
				pairingCode.set(rotated);
				listener.onPairingStateChanged(true, rotated, pairStore.listPeers().size());
			}
			try { Thread.sleep(500); } catch (InterruptedException ignored) { Thread.currentThread().interrupt(); }
		} catch (IOException e) {
			if (!closed.get() && BuildConfig.DEBUG) {
				Log.d(TAG, "Wireless client closed (" + transport + "): " + e.getMessage());
			}
		} finally {
			if (self != null) {
				boolean wasActive = activeClient.compareAndSet(self, null);
				self.close();
				if (wasActive && !closed.get()) {
					usbDevice.reset();
					listener.onClientDisconnected(null);
				}
			} else {
				if (tunnel != null) tunnel.close();
				closeQuietly(rawConnection);
			}
		}
	}

	private static byte[] buildPairGrant(byte[] deviceId, byte[] persistentKey) {
		String model = sanitizeLabel(Build.MODEL != null && !Build.MODEL.isEmpty() ? Build.MODEL : "Android");
		byte[] nameBytes = model.getBytes(StandardCharsets.UTF_8);
		byte[] grant = new byte[WirelessPairStore.DEVICE_ID_LEN + WirelessPairStore.PAIR_KEY_LEN + nameBytes.length];
		System.arraycopy(deviceId, 0, grant, 0, WirelessPairStore.DEVICE_ID_LEN);
		System.arraycopy(persistentKey, 0, grant, WirelessPairStore.DEVICE_ID_LEN, WirelessPairStore.PAIR_KEY_LEN);
		System.arraycopy(nameBytes, 0, grant,
				WirelessPairStore.DEVICE_ID_LEN + WirelessPairStore.PAIR_KEY_LEN, nameBytes.length);
		return grant;
	}

	private static String sanitizeLabel(String raw) {
		StringBuilder sb = new StringBuilder();
		for (int i = 0; i < raw.length() && sb.length() < 40; i++) {
			char c = raw.charAt(i);
			if (c >= 32 && c < 127 && c != '|' && c != '\r' && c != '\n') sb.append(c);
		}
		String out = sb.toString().trim();
		return out.isEmpty() ? "Android" : out;
	}

	@Override
	public void close() {
		if (!closed.compareAndSet(false, true)) return;
		ActiveClient client = activeClient.getAndSet(null);
		if (client != null) client.close();
		usbDevice.reset();
		closeQuietly(tcpServer);
		tcpServer = null;
		closeQuietly(btServer);
		btServer = null;
		if (udpDiscovery != null) {
			try { udpDiscovery.close(); } catch (RuntimeException ignored) { }
			udpDiscovery = null;
		}
		if (multicastLock != null) {
			try { if (multicastLock.isHeld()) multicastLock.release(); } catch (RuntimeException ignored) { }
			multicastLock = null;
		}
		if (nsdManager != null && nsdListener != null) {
			try { nsdManager.unregisterService(nsdListener); } catch (RuntimeException ignored) { }
			nsdManager = null;
			nsdListener = null;
		}
	}

	private static void closeQuietly(Closeable c) {
		if (c == null) return;
		try { c.close(); } catch (IOException ignored) { }
	}

	private static NetworkInterface findWifiNetworkInterface() {
		try {
			Enumeration<NetworkInterface> ifaces = NetworkInterface.getNetworkInterfaces();
			if (ifaces == null) return null;
			for (NetworkInterface nif : Collections.list(ifaces)) {
				if (!nif.isUp() || nif.isLoopback() || nif.isVirtual()) continue;
				String name = nif.getName() == null ? "" : nif.getName().toLowerCase(Locale.US);
				if (name.startsWith("wlan") || name.startsWith("eth") || name.startsWith("swlan")) {
					for (InetAddress addr : Collections.list(nif.getInetAddresses())) {
						if (addr instanceof Inet4Address && !addr.isLoopbackAddress() && !addr.isLinkLocalAddress()) {
							return nif;
						}
					}
				}
			}
		} catch (SocketException ignored) { }
		return null;
	}

	public static String findWifiIpv4Address() {
		try {
			Enumeration<NetworkInterface> ifaces = NetworkInterface.getNetworkInterfaces();
			if (ifaces == null) return null;
			List<String> preferred = new ArrayList<>();
			List<String> fallback = new ArrayList<>();
			for (NetworkInterface nif : Collections.list(ifaces)) {
				if (!nif.isUp() || nif.isLoopback() || nif.isVirtual()) continue;
				String name = nif.getName() == null ? "" : nif.getName().toLowerCase(Locale.US);
				if (isVpnOrCellular(name)) continue;
				for (InetAddress addr : Collections.list(nif.getInetAddresses())) {
					if (!(addr instanceof Inet4Address) || addr.isLoopbackAddress() || addr.isLinkLocalAddress()) {
						continue;
					}
					String ip = addr.getHostAddress();
					if (ip == null) continue;
					if (name.startsWith("wlan") || name.startsWith("eth") || name.startsWith("ap") || name.startsWith("swlan")) {
						preferred.add(ip);
					} else {
						fallback.add(ip);
					}
				}
			}
			if (!preferred.isEmpty()) return preferred.get(0);
			if (!fallback.isEmpty()) return fallback.get(0);
		} catch (SocketException ignored) { }
		return null;
	}

	private static boolean isVpnOrCellular(String name) {
		return name.startsWith("tun") || name.startsWith("tap") || name.startsWith("ppp")
				|| name.startsWith("wg") || name.startsWith("tailscale") || name.startsWith("rmnet")
				|| name.startsWith("ccmni") || name.startsWith("dummy") || name.startsWith("v4-");
	}
}
