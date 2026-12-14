package net.pp3345.ykdroid;

import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.util.Log;

import net.pp3345.ykdroid.backup.HmacProfile;
import net.pp3345.ykdroid.fido.CtapAuthenticator;
import net.pp3345.ykdroid.fido.PasskeyVault;
import net.pp3345.ykdroid.fido.usb.CtapHidTransport;
import net.pp3345.ykdroid.wireless.WirelessPairStore;
import net.pp3345.ykdroid.wireless.WirelessUsbServer;
import net.pp3345.ykdroid.yubikey.YubiOtpEmulator;

import java.io.File;
import java.io.IOException;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Application-owned controller for the rootless Wireless USB (Wi-Fi + Bluetooth) YubiKey session.
 * Persists across activity pauses/rotations via {@link WirelessUsbService} and tears down cleanly
 * whenever the vault locks or the user taps Stop.
 */
public final class WirelessUsbSession {
	private static final String TAG = "ykDroidWirelessUsb";

	public interface UiCallback {
		void onStateChanged(Snapshot state);
		void onApprovalRequested(PendingRequest request, CtapAuthenticator.RequestInfo info);
		void onApprovalCleared(PendingRequest request);
	}

	public static final class Snapshot {
		public final boolean active;
		public final boolean starting;
		public final boolean pairingOpen;
		public final String pairingCode;
		public final String wifiEndpoint;
		public final boolean bluetoothListening;
		public final String bluetoothStatus;
		public final int pairedCount;
		public final List<WirelessPairStore.PairedPeer> pairedPeers;
		public final String statusText;

		Snapshot(boolean active, boolean starting, boolean pairingOpen, String pairingCode,
		         String wifiEndpoint, boolean bluetoothListening, String bluetoothStatus,
		         int pairedCount, List<WirelessPairStore.PairedPeer> pairedPeers, String statusText) {
			this.active = active;
			this.starting = starting;
			this.pairingOpen = pairingOpen;
			this.pairingCode = pairingCode;
			this.wifiEndpoint = wifiEndpoint;
			this.bluetoothListening = bluetoothListening;
			this.bluetoothStatus = bluetoothStatus;
			this.pairedCount = pairedCount;
			this.pairedPeers = pairedPeers;
			this.statusText = statusText;
		}
	}

	public static final class PendingRequest {
		final ActiveSession session;
		final CtapHidTransport.Transaction transaction;
		final int commandCode;
		final CtapAuthenticator.RequestInfo info;
		private final byte[] command;
		private volatile boolean invalid;
		private Future<?> work;
		private byte[] response;
		volatile boolean systemApproved;
		volatile boolean silentPreflight;

		PendingRequest(ActiveSession session, CtapHidTransport.Transaction transaction,
		               byte[] command, CtapAuthenticator.RequestInfo info) {
			this.session = session;
			this.transaction = transaction;
			this.command = command.clone();
			this.commandCode = command.length == 0 ? -1 : command[0] & 255;
			this.info = info;
		}

		public CtapAuthenticator.RequestInfo getInfo() { return info; }
		synchronized byte[] copyCommand() { return invalid ? null : command.clone(); }
		synchronized void trackWork(Future<?> task) {
			if (invalid) task.cancel(true);
			else work = task;
		}
		synchronized void invalidate() {
			invalid = true;
			Arrays.fill(command, (byte) 0);
			if (response != null) Arrays.fill(response, (byte) 0);
			response = null;
			if (work != null) work.cancel(true);
			work = null;
		}
		synchronized void completed() {
			invalid = true;
			Arrays.fill(command, (byte) 0);
			work = null;
		}
		synchronized boolean publishResponse(byte[] result) {
			if (invalid) return false;
			response = result;
			return true;
		}
		synchronized byte[] takeResponse() {
			byte[] result = response;
			response = null;
			return result;
		}
	}

	private static final class ActiveSession {
		final long appGeneration;
		final long vaultGeneration;
		final CtapAuthenticator authenticator;
		final YubiOtpEmulator otpEmulator;
		final AtomicReference<PendingRequest> request = new AtomicReference<>();
		volatile WirelessUsbServer server;
		volatile CtapHidTransport transport;
		CtapHidTransport.Listener transportListener;
		volatile boolean starting = true;
		volatile boolean closed;
		boolean completedOperation;
		String wifiEndpoint = "";
		boolean bluetoothListening;
		String bluetoothStatus = "";
		boolean pairingOpen;
		String pairingCode;
		int pairedCount;
		String statusText = "";

		ActiveSession(long appGeneration, long vaultGeneration, PasskeyVault vault,
		              YkDroidApplication app, YubiOtpEmulator.SlotProvider otpProvider) {
			this.appGeneration = appGeneration;
			this.vaultGeneration = vaultGeneration;
			this.authenticator = new CtapAuthenticator(vault, app.hardwareCredentials(),
					Collections.singletonList("usb"), true);
			this.otpEmulator = new YubiOtpEmulator(otpProvider);
		}
	}

	private final YkDroidApplication app;
	private final Handler handler = new Handler(Looper.getMainLooper());
	private final ExecutorService lifecycleWorker = Executors.newSingleThreadExecutor();
	private volatile ActiveSession active;
	private volatile UiCallback uiCallback;
	private volatile String lastStatusText;
	private volatile PendingRequest awaitingUiApproval;

	private final Runnable tick = new Runnable() {
		@Override
		public void run() {
			ActiveSession target = active;
			if (target == null || target.closed) return;
			try {
				target.transport.tick(now());
			} catch (IOException | RuntimeException e) {
				if (BuildConfig.DEBUG) Log.w(TAG, "tick error", e);
			}
			if (active == target && !target.closed) handler.postDelayed(this, 100);
		}
	};

	WirelessUsbSession(YkDroidApplication app) {
		this.app = app;
		this.lastStatusText = app.getString(R.string.wireless_usb_idle);
	}

	public void attachUi(UiCallback callback) {
		uiCallback = callback;
		if (callback != null) {
			callback.onStateChanged(snapshot());
			PendingRequest pending = awaitingUiApproval;
			if (pending != null && requestValid(pending) && pending.info != null) {
				WirelessUsbService.clearApprovalNotification(app);
				callback.onApprovalRequested(pending, pending.info);
			}
		}
	}

	public void detachUi(UiCallback callback) {
		if (uiCallback == callback) uiCallback = null;
	}

	public boolean isActive() {
		ActiveSession target = active;
		return target != null && !target.closed;
	}

	public Snapshot snapshot() {
		ActiveSession target = active;
		if (target == null || target.closed) {
			WirelessPairStore store = new WirelessPairStore(
					new File(app.getNoBackupFilesDir(), "wireless_usb_pairs.dat"));
			List<WirelessPairStore.PairedPeer> peers = store.listPeers();
			return new Snapshot(false, false, false, null, "", false, "",
					peers.size(), peers, lastStatusText);
		}
		List<WirelessPairStore.PairedPeer> peers = target.server != null
				? target.server.getPairStore().listPeers() : Collections.emptyList();
		return new Snapshot(true, target.starting, target.pairingOpen, target.pairingCode,
				target.wifiEndpoint, target.bluetoothListening, target.bluetoothStatus,
				peers.size(), peers, target.statusText);
	}

	public void start() {
		if (active != null && !active.closed) {
			notifyUiState();
			return;
		}
		app.checkExpiry();
		if (!app.vaultOpen()) return;

		final long appGen = app.sessionGeneration();
		final long vaultGen = VaultSession.generation();
		final AtomicReference<ActiveSession> holder = new AtomicReference<>();

		YubiOtpEmulator.SlotProvider otpProvider = new YubiOtpEmulator.SlotProvider() {
			@Override
			public boolean isConfigured(int slot) {
				ActiveSession current = holder.get();
				if (!sessionValid(current) || current.vaultGeneration != VaultSession.generation()) return false;
				return findHmacProfileForSlot(slot) != null;
			}

			@Override
			public byte[] computeHmac(int slot, byte[] challenge) throws IOException {
				ActiveSession current = holder.get();
				if (!sessionValid(current) || current.vaultGeneration != VaultSession.generation()) return null;
				String profileId = findHmacProfileForSlot(slot);
				if (profileId == null) return null;
				byte[] response = SavedKeyResponder.respond(profileId, challenge, current.vaultGeneration);
				handler.post(() -> {
					if (sessionValid(current)) {
						app.userActivity();
						current.completedOperation = true;
						setStatus(current, app.getString(R.string.usb_emulation_otp_answered));
					}
				});
				return response;
			}
		};

		final ActiveSession target = new ActiveSession(appGen, vaultGen, app.passkeys(), app, otpProvider);
		holder.set(target);

		target.transportListener = new CtapHidTransport.Listener() {
			@Override
			public void onReport(byte[] report) throws IOException {
				try {
					if (target.closed || active != target || target.server == null) {
						throw new IOException("Wireless USB session closed");
					}
					target.server.sendFidoInReport(report);
				} finally {
					Arrays.fill(report, (byte) 0);
				}
			}

			@Override
			public void onRequest(CtapHidTransport.Transaction transaction, byte[] command) {
				handler.post(() -> {
					if (sessionValid(target)) {
						app.userActivity();
						if (!target.completedOperation) {
							setStatus(target, app.getString(R.string.usb_emulation_host_detected));
						}
					}
				});
				PendingRequest placeholder = new PendingRequest(target, transaction, command, null);
				PendingRequest previous = target.request.getAndSet(placeholder);
				if (previous != null) invalidateRequest(previous);
				placeholder.trackWork(app.vaultWorker().submit(() -> inspectRequest(placeholder)));
			}

			@Override
			public void onCancelled(CtapHidTransport.Transaction transaction) {
				PendingRequest req = target.request.get();
				if (req != null && req.transaction == transaction && target.request.compareAndSet(req, null)) {
					invalidateRequest(req);
				}
			}

			@Override
			public void onSessionReset() {
				PendingRequest req = target.request.getAndSet(null);
				if (req != null) invalidateRequest(req);
				app.vaultWorker().execute(target.authenticator::cancel);
			}
		};
		target.transport = new CtapHidTransport(target.transportListener);

		target.server = new WirelessUsbServer(app, new WirelessUsbServer.Listener() {
			@Override
			public void onListening(String wifiEndpoint, boolean btListening, String btStatus,
			                        boolean pairingOpen, String code, int pairedCount) {
				handler.post(() -> {
					if (!sessionValid(target)) {
						target.server.close();
						return;
					}
					target.starting = false;
					target.wifiEndpoint = wifiEndpoint;
					target.bluetoothListening = btListening;
					target.bluetoothStatus = btStatus;
					target.pairingOpen = pairingOpen;
					target.pairingCode = code;
					target.pairedCount = pairedCount;
					String msg = pairedCount > 0
							? app.getString(R.string.wireless_usb_ready_auto)
							: app.getString(R.string.wireless_usb_waiting_first_pair);
					setStatus(target, msg);
				});
			}

			@Override
			public void onPairingStateChanged(boolean pairingOpen, String code, int pairedCount) {
				handler.post(() -> {
					if (!sessionValid(target)) return;
					target.pairingOpen = pairingOpen;
					target.pairingCode = code;
					target.pairedCount = pairedCount;
					notifyUiState();
				});
			}

			@Override
			public void onClientConnected(WirelessUsbServer.Transport transport, String peerLabel, boolean newlyPaired) {
				handler.post(() -> {
					if (!sessionValid(target)) return;
					app.userActivity();
					int res = transport == WirelessUsbServer.Transport.BLUETOOTH
							? R.string.wireless_usb_connected_bt : R.string.wireless_usb_connected_wifi;
					setStatus(target, app.getString(res, peerLabel));
				});
			}

			@Override
			public void onUsbAttached(WirelessUsbServer.Transport transport) {
				resetTransport(target);
				handler.post(() -> {
					if (!sessionValid(target)) return;
					app.userActivity();
					int res = transport == WirelessUsbServer.Transport.BLUETOOTH
							? R.string.wireless_usb_attached_bt : R.string.wireless_usb_attached_wifi;
					setStatus(target, app.getString(res));
				});
			}

			@Override
			public void onUsbDetached() {
				resetTransport(target);
			}

			@Override
			public void onClientDisconnected(String reason) {
				resetTransport(target);
				handler.post(() -> {
					if (!sessionValid(target)) return;
					setStatus(target, app.getString(R.string.wireless_usb_disconnected));
				});
			}

			@Override
			public void onFidoOutReport(byte[] report) {
				try {
					if (sessionValid(target)) target.transport.receive(report, now());
				} catch (IOException | RuntimeException e) {
					if (BuildConfig.DEBUG) Log.w(TAG, "FIDO OUT receive error", e);
				} finally {
					Arrays.fill(report, (byte) 0);
				}
			}

			@Override
			public void onOtpSetReport(byte[] report) {
				try {
					if (sessionValid(target)) target.otpEmulator.setFeatureReport(report);
				} finally {
					Arrays.fill(report, (byte) 0);
				}
			}

			@Override
			public byte[] onOtpGetReport() {
				if (!sessionValid(target)) return new byte[YubiOtpEmulator.FEATURE_REPORT_SIZE];
				return target.otpEmulator.getFeatureReport();
			}
		});

		active = target;
		target.statusText = app.getString(R.string.wireless_usb_starting);
		lastStatusText = target.statusText;
		WirelessUsbService.startForegroundService(app, target.statusText);
		notifyUiState();
		handler.post(tick);

		lifecycleWorker.execute(() -> {
			try {
				if (sessionValid(target)) target.server.start();
				else target.server.close();
			} catch (IOException e) {
				if (BuildConfig.DEBUG) Log.w(TAG, "Wireless USB start failed", e);
				handler.post(() -> {
					if (active == target) stop(R.string.wireless_usb_start_failed);
				});
			}
		});
	}

	public void openPairingWindow() {
		ActiveSession target = active;
		if (target != null && !target.closed && target.server != null) {
			target.server.openPairingWindow();
		}
	}

	public void forgetAllPairedPcs() {
		ActiveSession target = active;
		if (target != null && !target.closed && target.server != null) {
			lifecycleWorker.execute(target.server::clearPairedPeers);
		} else {
			lifecycleWorker.execute(() -> {
				try {
					new WirelessPairStore(new File(app.getNoBackupFilesDir(), "wireless_usb_pairs.dat")).clearPeers();
				} catch (IOException ignored) { }
				handler.post(this::notifyUiState);
			});
		}
	}

	public void stop(int messageRes) {
		stopWithMessage(app.getString(messageRes));
	}

	public void stopWithMessage(String message) {
		ActiveSession target = active;
		active = null;
		awaitingUiApproval = null;
		handler.removeCallbacks(tick);
		if (target != null) {
			target.closed = true;
			PendingRequest req = target.request.getAndSet(null);
			if (req != null) invalidateRequest(req);
			if (target.transport != null) target.transport.close();
			target.otpEmulator.reset();
			WirelessUsbServer server = target.server;
			if (server != null) lifecycleWorker.execute(server::close);
			app.vaultWorker().execute(target.authenticator::cancel);
		}
		lastStatusText = message;
		WirelessUsbService.stopService(app);
		notifyUiState();
	}

	public void submitApproval(PendingRequest request, CtapAuthenticator.Approval approval) {
		if (awaitingUiApproval == request) awaitingUiApproval = null;
		WirelessUsbService.clearApprovalNotification(app);
		if (!requestValid(request)) return;
		try {
			request.session.transport.keepAlive(request.transaction, CtapHidTransport.STATUS_PROCESSING, now());
		} catch (IOException e) {
			if (BuildConfig.DEBUG) Log.w(TAG, "keepAlive processing failed", e);
			return;
		}
		request.trackWork(app.vaultWorker().submit(() -> runCommand(request, approval)));
	}

	public boolean isRequestValid(PendingRequest request) {
		return requestValid(request);
	}

	public byte[] copyRequestCommand(PendingRequest request) {
		return request == null ? null : request.copyCommand();
	}

	public void markSystemApproved(PendingRequest request) {
		if (request != null) request.systemApproved = true;
	}

	private void inspectRequest(PendingRequest rawRequest) {
		byte[] command = null;
		try {
			if (!requestValid(rawRequest)) return;
			command = rawRequest.copyCommand();
			if (command == null) return;
			CtapAuthenticator.RequestInfo info = rawRequest.session.authenticator.inspect(command);
			if (!requestValid(rawRequest)) return;
			if (info.getCommandCode() == 2 && !info.requiresUserPresence()) {
				rawRequest.silentPreflight = true;
				runCommand(rawRequest, null);
			} else if (info.getCommandCode() == 4 || info.getCommandCode() == 8) {
				runCommand(rawRequest, null);
			} else {
				PendingRequest rich = new PendingRequest(rawRequest.session, rawRequest.transaction, command, info);
				if (!rawRequest.session.request.compareAndSet(rawRequest, rich)) return;
				rawRequest.completed();
				handler.post(() -> dispatchApprovalRequest(rich, info));
			}
		} catch (IOException | RuntimeException error) {
			runCommand(rawRequest, null);
		} finally {
			if (command != null) Arrays.fill(command, (byte) 0);
		}
	}

	private void dispatchApprovalRequest(PendingRequest request, CtapAuthenticator.RequestInfo info) {
		if (!requestValid(request)) return;
		request.session.completedOperation = false;
		try {
			request.session.transport.keepAlive(request.transaction, CtapHidTransport.STATUS_UPNEEDED, now());
		} catch (IOException e) {
			if (BuildConfig.DEBUG) Log.w(TAG, "keepAlive UPNEEDED failed", e);
			return;
		}
		awaitingUiApproval = request;
		setStatus(request.session, app.getString(R.string.usb_emulation_waiting_approval));
		UiCallback cb = uiCallback;
		if (cb != null) {
			cb.onApprovalRequested(request, info);
		} else {
			String account = info.getUserName().isEmpty()
					? app.getString(R.string.passkey_account_chooser) : info.getUserName();
			String detail = app.getString(R.string.passkey_confirm, info.getOperation(), info.getRpId(), account);
			WirelessUsbService.notifyApprovalNeeded(app, detail);
		}
	}

	private void runCommand(PendingRequest request, CtapAuthenticator.Approval approval) {
		byte[] command = null;
		byte[] response = null;
		try {
			if (!requestValid(request)) return;
			command = request.copyCommand();
			if (command == null) return;
			PasskeyVault vault = app.passkeys();
			synchronized (vault) {
				if (!requestValid(request)) return;
				if (approval != null && !request.systemApproved) return;
				response = request.session.authenticator.handle(command, approval);
			}
			if (!request.publishResponse(response)) return;
			response = null;
			handler.post(() -> completeRequest(request));
		} finally {
			if (command != null) Arrays.fill(command, (byte) 0);
			if (response != null) Arrays.fill(response, (byte) 0);
		}
	}

	private void completeRequest(PendingRequest request) {
		byte[] response = request.takeResponse();
		if (response == null) return;
		try {
			if (!requestValid(request)) return;
			boolean sent = request.session.transport.complete(request.transaction, response, now());
			request.session.request.compareAndSet(request, null);
			if (awaitingUiApproval == request) awaitingUiApproval = null;
			request.completed();
			WirelessUsbService.clearApprovalNotification(app);
			UiCallback cb = uiCallback;
			if (cb != null) cb.onApprovalCleared(request);
			if (!sent) return;
			app.userActivity();
			if (request.silentPreflight) {
				// Preserve visible status for silent allowList probes.
			} else if (response[0] == 0) {
				if (request.commandCode == 1) {
					request.session.completedOperation = true;
					setStatus(request.session, app.getString(R.string.usb_emulation_created));
				} else if (request.commandCode == 2 || request.commandCode == 8) {
					request.session.completedOperation = true;
					setStatus(request.session, app.getString(R.string.usb_emulation_signed_in));
				}
			} else if (request.commandCode == 1 || request.commandCode == 2 || !request.session.completedOperation) {
				setStatus(request.session, app.getString(R.string.passkey_request_rejected, response[0] & 255));
			}
		} catch (IOException | RuntimeException e) {
			if (BuildConfig.DEBUG) Log.w(TAG, "completeRequest error", e);
		} finally {
			Arrays.fill(response, (byte) 0);
		}
	}

	private void invalidateRequest(PendingRequest req) {
		req.invalidate();
		if (awaitingUiApproval == req) awaitingUiApproval = null;
		WirelessUsbService.clearApprovalNotification(app);
		handler.post(() -> {
			UiCallback cb = uiCallback;
			if (cb != null) cb.onApprovalCleared(req);
		});
	}

	private void setStatus(ActiveSession target, String text) {
		target.statusText = text;
		lastStatusText = text;
		WirelessUsbService.updateStatus(app, text);
		notifyUiState();
	}

	private void notifyUiState() {
		UiCallback cb = uiCallback;
		if (cb != null) cb.onStateChanged(snapshot());
	}

	private boolean sessionValid(ActiveSession target) {
		return target != null && !target.closed && active == target
				&& app.vaultOpen() && target.appGeneration == app.sessionGeneration();
	}

	private boolean requestValid(PendingRequest request) {
		if (request == null || request.invalid || !sessionValid(request.session)
				|| request.session.request.get() != request) return false;
		try {
			return request.session.transport.isActive(request.transaction, now());
		} catch (IOException error) {
			return false;
		}
	}

	private static void resetTransport(ActiveSession target) {
		if (target == null || target.closed) return;
		CtapHidTransport old = target.transport;
		target.transport = new CtapHidTransport(target.transportListener);
		if (old != null) old.close();
		target.otpEmulator.reset();
	}

	private static String findHmacProfileForSlot(int slot) {
		if (!VaultSession.isUnlocked()) return null;
		List<HmacProfile> profiles = VaultSession.profiles();
		for (HmacProfile profile : profiles) {
			if (profile.getSlot() == slot) return profile.getId();
		}
		return null;
	}

	private static long now() { return SystemClock.elapsedRealtime(); }
}
