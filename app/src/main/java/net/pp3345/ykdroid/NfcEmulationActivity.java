package net.pp3345.ykdroid;

import android.app.Activity;
import android.app.KeyguardManager;
import android.content.ComponentName;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.nfc.NfcAdapter;
import android.nfc.cardemulation.CardEmulation;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import net.pp3345.ykdroid.nfc.HardwareKeyHceService;

/**
 * Foreground NFC hardware-key emulation screen (Android HCE, no root required).
 * Arms FIDO2 (A0000006472F0001) and YubiKey OTP/HMAC-SHA1 (A0000005272001) emulation
 * for a bounded window after fresh Android screen-lock verification.
 */
public final class NfcEmulationActivity extends Activity
		implements YkDroidApplication.LockListener, NfcEmulationSession.Listener {
	private static final int AUTH_REQUEST = 51;
	private final Handler handler = new Handler(Looper.getMainLooper());
	private YkDroidApplication application;
	private NfcAdapter nfcAdapter;
	private CardEmulation cardEmulation;
	private ComponentName hceService;
	private TextView status;
	private Button start;
	private Button stop;
	private boolean hceSupported;
	private boolean awaitingAuth;
	private boolean alive = true;
	private final Runnable tick = new Runnable() {
		@Override public void run() {
			if (!alive || application == null) return;
			if (!application.nfcEmulation().isArmed()) {
				stopSession(R.string.nfc_emulation_timeout);
				return;
			}
			long remainingSec = (application.nfcEmulation().remainingMs() + 999) / 1000;
			if (status != null && remainingSec > 0) {
				// Only refresh countdown while waiting for a tap.
				CharSequence current = status.getText();
				if (current != null && current.toString().startsWith(getString(R.string.nfc_emulation_ready_prefix))) {
					status.setText(getString(R.string.nfc_emulation_ready, remainingSec));
				}
			}
			handler.postDelayed(this, 1000);
		}
	};

	@Override protected void onCreate(Bundle state) {
		super.onCreate(state);
		getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
		application = VaultUi.app(this);
		application.listen(this);
		hceSupported = getPackageManager().hasSystemFeature(PackageManager.FEATURE_NFC_HOST_CARD_EMULATION);
		nfcAdapter = NfcAdapter.getDefaultAdapter(this);
		if (hceSupported && nfcAdapter != null) {
			cardEmulation = CardEmulation.getInstance(nfcAdapter);
			hceService = new ComponentName(this, HardwareKeyHceService.class);
		}

		LinearLayout content = VaultUi.column(this);
		int padding = VaultUi.dp(this, 20);
		content.setPadding(padding, padding, padding, padding);
		LinearLayout instructions = VaultUi.card(this, content, R.string.nfc_emulation_title, R.string.nfc_emulation_help);
		instructions.addView(VaultUi.text(this, getString(R.string.nfc_emulation_steps), 15));

		status = VaultUi.text(this, getString(R.string.nfc_emulation_idle), 16);
		status.setPadding(VaultUi.dp(this, 4), padding, VaultUi.dp(this, 4), padding);
		status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
		content.addView(status);

		start = VaultUi.action(this, content, R.string.nfc_emulation_start, this::requestStart);
		stop = VaultUi.action(this, content, R.string.nfc_emulation_stop,
				() -> stopSession(R.string.nfc_emulation_stopped));
		VaultUi.secondary(stop);

		ScrollView scroll = new ScrollView(this);
		scroll.addView(content);
		VaultUi.attach(this, scroll, getString(R.string.nfc_emulation_title), -1, null);
		render();
	}

	@Override protected void onResume() {
		super.onResume();
		if (application != null) {
			application.checkExpiry();
			if (!application.vaultOpen() && application.nfcEmulation().isArmed()) {
				stopSession(R.string.nfc_emulation_locked);
			}
		}
		updatePreferredService();
		render();
	}

	@Override protected void onPause() {
		unsetPreferredService();
		super.onPause();
	}

	@Override protected void onStop() {
		if (!awaitingAuth && application != null && application.nfcEmulation().isArmed()) {
			stopSession(R.string.nfc_emulation_stopped);
		}
		super.onStop();
	}

	@Override protected void onDestroy() {
		alive = false;
		handler.removeCallbacksAndMessages(null);
		unsetPreferredService();
		if (application != null) {
			application.nfcEmulation().disarm();
			application.unlisten(this);
		}
		super.onDestroy();
	}

	@Override public void onBackPressed() {
		stopSession(R.string.nfc_emulation_stopped);
		VaultUi.backToHome(this);
	}

	@Override public void onUserInteraction() {
		super.onUserInteraction();
		if (application != null) application.userActivity();
	}

	@SuppressWarnings("deprecation")
	private void requestStart() {
		if (!alive || application == null || application.nfcEmulation().isArmed()) return;
		application.checkExpiry();
		if (!application.vaultOpen()) { application.requestAppAccess(this); return; }
		if (!hceSupported || nfcAdapter == null) {
			setStatus(R.string.nfc_emulation_unsupported);
			return;
		}
		if (!nfcAdapter.isEnabled()) {
			setStatus(R.string.nfc_emulation_disabled);
			return;
		}
		KeyguardManager manager = (KeyguardManager) getSystemService(KEYGUARD_SERVICE);
		boolean secure = manager != null && (Build.VERSION.SDK_INT >= 23
				? manager.isDeviceSecure() : manager.isKeyguardSecure());
		if (!secure) {
			setStatus(R.string.passkey_device_lock);
			return;
		}
		Intent confirm = manager.createConfirmDeviceCredentialIntent(
				getString(R.string.nfc_emulation_title),
				getString(R.string.nfc_emulation_auth_prompt));
		if (confirm == null) {
			setStatus(R.string.passkey_device_lock);
			return;
		}
		awaitingAuth = true;
		try {
			startActivityForResult(confirm, AUTH_REQUEST);
		} catch (RuntimeException error) {
			awaitingAuth = false;
			setStatus(R.string.nfc_emulation_idle);
		}
	}

	@Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
		super.onActivityResult(requestCode, resultCode, data);
		if (requestCode != AUTH_REQUEST) return;
		boolean expected = awaitingAuth;
		awaitingAuth = false;
		if (!alive || !expected || resultCode != RESULT_OK) {
			setStatus(R.string.nfc_emulation_idle);
			render();
			return;
		}
		if (!application.nfcEmulation().arm(NfcEmulationSession.DEFAULT_ARM_DURATION_MS, this)) {
			setStatus(R.string.nfc_emulation_locked);
			render();
			return;
		}
		getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
		updatePreferredService();
		long sec = NfcEmulationSession.DEFAULT_ARM_DURATION_MS / 1000;
		status.setText(getString(R.string.nfc_emulation_ready, sec));
		handler.removeCallbacks(tick);
		handler.postDelayed(tick, 1000);
		render();
	}

	private void stopSession(int message) {
		handler.removeCallbacks(tick);
		unsetPreferredService();
		if (application != null) application.nfcEmulation().disarm();
		getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
		if (alive) {
			setStatus(message);
			render();
		}
	}

	@Override public void onNfcActivity(int statusStringRes) {
		handler.post(() -> {
			if (alive) setStatus(statusStringRes);
		});
	}

	@Override public void onDisarmed() {
		handler.post(() -> {
			if (!alive) return;
			handler.removeCallbacks(tick);
			unsetPreferredService();
			getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
			render();
		});
	}

	@Override public void onVaultLocked() {
		if (application != null) application.nfcEmulation().disarm();
		handler.post(() -> {
			if (alive) stopSession(R.string.nfc_emulation_locked);
		});
	}

	private void updatePreferredService() {
		if (cardEmulation != null && hceService != null && application != null && application.nfcEmulation().isArmed()) {
			try { cardEmulation.setPreferredService(this, hceService); }
			catch (RuntimeException ignored) { }
		}
	}

	private void unsetPreferredService() {
		if (cardEmulation != null) {
			try { cardEmulation.unsetPreferredService(this); }
			catch (RuntimeException ignored) { }
		}
	}

	private void render() {
		if (!alive || start == null) return;
		boolean armed = application != null && application.nfcEmulation().isArmed();
		boolean usable = hceSupported && nfcAdapter != null;
		start.setEnabled(!armed && usable && application != null && application.vaultOpen());
		start.setVisibility(armed ? View.GONE : View.VISIBLE);
		stop.setVisibility(armed ? View.VISIBLE : View.GONE);
		if (!usable && status != null) status.setText(R.string.nfc_emulation_unsupported);
	}

	private void setStatus(int message) {
		if (alive && status != null) status.setText(message);
	}
}
