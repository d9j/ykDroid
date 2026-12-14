package net.pp3345.ykdroid;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.KeyguardManager;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Typeface;
import android.os.Build;
import android.os.Bundle;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;

import net.pp3345.ykdroid.fido.CtapAuthenticator;
import net.pp3345.ykdroid.wireless.WirelessPairStore;
import net.pp3345.ykdroid.wireless.WirelessTunnel;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * UI for the persistent, rootless Wireless USB (Wi-Fi + Bluetooth) YubiKey session.
 * The server stays running in {@link WirelessUsbService} across app switches until
 * explicitly stopped or ykDroid's vault locks.
 */
public final class WirelessUsbActivity extends Activity
		implements YkDroidApplication.LockListener, WirelessUsbSession.UiCallback {
	private static final int AUTH = 42;
	private static final int REQ_PERMISSIONS = 43;

	private YkDroidApplication application;
	private WirelessUsbSession wirelessSession;
	private boolean alive = true;
	private boolean foreground;

	private TextView status;
	private LinearLayout detailsCard;
	private TextView detailsHint;
	private TextView detailsText;
	private ProgressBar progress;
	private Button start;
	private Button pairNew;
	private Button forgetPeers;
	private Button stop;

	private AlertDialog consent;
	private WirelessUsbSession.PendingRequest consentRequest;
	private WirelessUsbSession.PendingRequest authenticationRequest;
	private boolean awaitingAuthentication;

	@Override
	protected void onCreate(Bundle state) {
		super.onCreate(state);
		getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
		application = VaultUi.app(this);
		wirelessSession = application.wirelessUsb();
		application.listen(this);

		LinearLayout content = VaultUi.column(this);
		int padding = VaultUi.dp(this, 20);
		content.setPadding(padding, padding, padding, padding);

		LinearLayout instructions = VaultUi.card(this, content,
				R.string.wireless_usb_title, R.string.wireless_usb_help);
		TextView steps = VaultUi.text(this, getString(R.string.wireless_usb_steps), 14);
		instructions.addView(steps);

		detailsCard = VaultUi.card(this, content,
				R.string.wireless_usb_details_title, R.string.wireless_usb_details_hint_paired);
		detailsHint = (TextView) detailsCard.getChildAt(1);
		detailsText = VaultUi.text(this, "", 14);
		detailsText.setTypeface(Typeface.MONOSPACE);
		detailsText.setTextIsSelectable(true);
		detailsCard.addView(detailsText);
		detailsCard.setVisibility(View.GONE);

		status = VaultUi.text(this, getString(R.string.wireless_usb_idle), 16);
		status.setPadding(VaultUi.dp(this, 4), padding, VaultUi.dp(this, 4), padding);
		status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
		content.addView(status);

		progress = new ProgressBar(this);
		content.addView(progress, new LinearLayout.LayoutParams(-1, VaultUi.dp(this, 40)));

		start = VaultUi.action(this, content, R.string.wireless_usb_start, this::requestStart);
		pairNew = VaultUi.action(this, content, R.string.wireless_usb_pair_new, () -> wirelessSession.openPairingWindow());
		VaultUi.secondary(pairNew);
		forgetPeers = VaultUi.action(this, content, R.string.wireless_usb_forget_peers, this::confirmForgetPeers);
		VaultUi.secondary(forgetPeers);
		stop = VaultUi.action(this, content, R.string.wireless_usb_stop,
				() -> wirelessSession.stop(R.string.wireless_usb_stopped));
		VaultUi.secondary(stop);

		ScrollView scroll = new ScrollView(this);
		scroll.addView(content);
		VaultUi.attach(this, scroll, getString(R.string.wireless_usb_title), -1, null);
		render(wirelessSession.snapshot());
	}

	@Override
	protected void onResume() {
		super.onResume();
		foreground = true;
		if (application != null) {
			application.checkExpiry();
		}
		wirelessSession.attachUi(this);
	}

	@Override
	protected void onPause() {
		foreground = false;
		if (!awaitingAuthentication) {
			wirelessSession.detachUi(this);
		}
		super.onPause();
	}

	@Override
	protected void onDestroy() {
		alive = false;
		wirelessSession.detachUi(this);
		if (consent != null) {
			consent.dismiss();
			consent = null;
		}
		if (application != null) application.unlisten(this);
		super.onDestroy();
	}

	@Override
	public void onBackPressed() {
		// Keep foreground service running if active; user can stop via notification or Stop button.
		VaultUi.backToHome(this);
	}

	@Override
	public void onUserInteraction() {
		super.onUserInteraction();
		if (application != null) application.userActivity();
	}

	private void requestStart() {
		if (!alive || !foreground) return;
		application.checkExpiry();
		if (!application.vaultOpen()) {
			application.requestAppAccess(this);
			return;
		}
		if (!isDeviceSecure()) {
			status.setText(R.string.passkey_device_lock);
			return;
		}
		List<String> needed = new ArrayList<>();
		if (Build.VERSION.SDK_INT >= 31
				&& checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) != PackageManager.PERMISSION_GRANTED) {
			needed.add(Manifest.permission.BLUETOOTH_CONNECT);
		}
		if (Build.VERSION.SDK_INT >= 33
				&& checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
			needed.add(Manifest.permission.POST_NOTIFICATIONS);
		}
		if (Build.VERSION.SDK_INT >= 23 && !needed.isEmpty()) {
			requestPermissions(needed.toArray(new String[0]), REQ_PERMISSIONS);
			return;
		}
		wirelessSession.start();
	}

	@Override
	public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
		super.onRequestPermissionsResult(requestCode, permissions, grantResults);
		if (requestCode == REQ_PERMISSIONS) {
			wirelessSession.start();
		}
	}

	private boolean isDeviceSecure() {
		KeyguardManager manager = (KeyguardManager) getSystemService(KEYGUARD_SERVICE);
		if (manager == null) return false;
		return Build.VERSION.SDK_INT >= 23 ? manager.isDeviceSecure() : manager.isKeyguardSecure();
	}

	private void confirmForgetPeers() {
		new AlertDialog.Builder(this)
				.setTitle(R.string.wireless_usb_forget_confirm_title)
				.setMessage(R.string.wireless_usb_forget_confirm_body)
				.setNegativeButton(android.R.string.cancel, null)
				.setPositiveButton(android.R.string.ok, (d, w) -> wirelessSession.forgetAllPairedPcs())
				.show();
	}

	@Override
	public void onStateChanged(WirelessUsbSession.Snapshot state) {
		if (!alive) return;
		render(state);
	}

	private void render(WirelessUsbSession.Snapshot state) {
		if (!alive || start == null) return;
		status.setText(state.statusText);
		progress.setVisibility(state.active && state.starting ? View.VISIBLE : View.GONE);
		start.setVisibility(state.active ? View.GONE : View.VISIBLE);
		stop.setVisibility(state.active ? View.VISIBLE : View.GONE);
		pairNew.setVisibility(state.active && !state.pairingOpen ? View.VISIBLE : View.GONE);
		forgetPeers.setVisibility(state.pairedCount > 0 ? View.VISIBLE : View.GONE);

		if (state.active && !state.starting) {
			String btLabel = formatBtStatus(state.bluetoothListening, state.bluetoothStatus);
			String peersLabel = formatPeers(state.pairedPeers);
			if (state.pairingOpen && state.pairingCode != null) {
				detailsHint.setText(R.string.wireless_usb_details_hint_pairing);
				detailsText.setText(getString(R.string.wireless_usb_details_pairing_body,
						WirelessTunnel.formatPairingCode(state.pairingCode),
						state.wifiEndpoint, btLabel, peersLabel));
			} else {
				detailsHint.setText(R.string.wireless_usb_details_hint_paired);
				detailsText.setText(getString(R.string.wireless_usb_details_auto_body,
						state.wifiEndpoint, btLabel, peersLabel));
			}
			detailsCard.setVisibility(View.VISIBLE);
		} else {
			detailsCard.setVisibility(View.GONE);
		}
	}

	private String formatPeers(List<WirelessPairStore.PairedPeer> peers) {
		if (peers == null || peers.isEmpty()) return getString(R.string.wireless_usb_no_paired_pcs);
		StringBuilder sb = new StringBuilder();
		for (int i = 0; i < peers.size(); i++) {
			if (i > 0) sb.append(", ");
			sb.append(peers.get(i).name);
		}
		return sb.toString();
	}

	private String formatBtStatus(boolean listening, String statusCode) {
		if (listening) return getString(R.string.wireless_usb_bt_ready);
		if ("disabled".equals(statusCode)) return getString(R.string.wireless_usb_bt_disabled);
		if ("permission_needed".equals(statusCode)) return getString(R.string.wireless_usb_bt_permission);
		return getString(R.string.wireless_usb_bt_unavailable);
	}

	@Override
	public void onApprovalRequested(WirelessUsbSession.PendingRequest request, CtapAuthenticator.RequestInfo info) {
		if (!alive || !foreground || !wirelessSession.isRequestValid(request)) return;
		if (consentRequest == request && consent != null && consent.isShowing()) return;
		clearConsentDialog();
		String account = info.getUserName().isEmpty() ? getString(R.string.passkey_account_chooser) : info.getUserName();
		consentRequest = request;
		consent = new AlertDialog.Builder(this)
				.setTitle(R.string.passkey_confirm_title)
				.setMessage(getString(R.string.passkey_confirm, info.getOperation(), info.getRpId(), account))
				.setNegativeButton(android.R.string.cancel, (dialog, which) -> {
					clearConsentDialog();
					wirelessSession.submitApproval(request, null);
				})
				.setPositiveButton(android.R.string.ok, (dialog, which) -> authenticateRequest(request, info.getRpId()))
				.create();
		if (consent.getWindow() != null) consent.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
		consent.setOnCancelListener(dialog -> {
			clearConsentDialog();
			wirelessSession.submitApproval(request, null);
		});
		consent.show();
	}

	@Override
	public void onApprovalCleared(WirelessUsbSession.PendingRequest request) {
		if (consentRequest == request) clearConsentDialog();
		if (authenticationRequest == request) {
			authenticationRequest = null;
			awaitingAuthentication = false;
			try { finishActivity(AUTH); } catch (RuntimeException ignored) { }
		}
	}

	@SuppressWarnings("deprecation")
	private void authenticateRequest(WirelessUsbSession.PendingRequest request, String rpId) {
		clearConsentDialog();
		if (!foreground || !wirelessSession.isRequestValid(request)) {
			wirelessSession.submitApproval(request, null);
			return;
		}
		KeyguardManager manager = (KeyguardManager) getSystemService(KEYGUARD_SERVICE);
		Intent confirmation = manager == null ? null
				: manager.createConfirmDeviceCredentialIntent(getString(R.string.passkey_device_auth), rpId);
		if (confirmation == null) {
			wirelessSession.submitApproval(request, null);
			status.setText(R.string.passkey_device_lock);
			return;
		}
		authenticationRequest = request;
		awaitingAuthentication = true;
		try {
			startActivityForResult(confirmation, AUTH);
		} catch (RuntimeException error) {
			authenticationRequest = null;
			awaitingAuthentication = false;
			wirelessSession.submitApproval(request, null);
		}
	}

	@Override
	protected void onActivityResult(int requestCode, int resultCode, Intent data) {
		super.onActivityResult(requestCode, resultCode, data);
		if (requestCode != AUTH) return;
		WirelessUsbSession.PendingRequest request = authenticationRequest;
		boolean expected = awaitingAuthentication;
		authenticationRequest = null;
		awaitingAuthentication = false;
		if (request == null || !wirelessSession.isRequestValid(request)) return;
		CtapAuthenticator.Approval approval = null;
		byte[] command = null;
		try {
			if (expected && resultCode == RESULT_OK) {
				command = wirelessSession.copyRequestCommand(request);
				if (command != null && wirelessSession.isRequestValid(request)) {
					approval = CtapAuthenticator.Approval.afterSystemDeviceAuthentication(command);
					wirelessSession.markSystemApproved(request);
				}
			}
		} finally {
			if (command != null) Arrays.fill(command, (byte) 0);
		}
		wirelessSession.submitApproval(request, approval);
	}

	private void clearConsentDialog() {
		if (consent != null) {
			consent.dismiss();
			consent = null;
		}
		consentRequest = null;
	}

	@Override
	public void onVaultLocked() {
		runOnUiThread(() -> {
			clearConsentDialog();
			if (alive && foreground) application.requestAppAccess(this);
		});
	}
}
