package net.pp3345.ykdroid;

import android.app.Activity;
import android.os.Bundle;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.ProgressBar;
import android.widget.TextView;
import android.view.View;

import net.pp3345.ykdroid.backup.HmacProfile;
import net.pp3345.ykdroid.yubikey.HmacKeyProvisioner;
import net.pp3345.ykdroid.yubikey.Slot;

import java.util.Arrays;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/** Receives only a profile ID; secrets never travel in intents or saved activity state. */
public final class KeyOperationActivity extends Activity implements SetupConnection.Listener, YkDroidApplication.LockListener {
	static final String PROFILE_ID = "profileId";
	static final String VERIFY_ONLY = "verifyOnly";
	private final ExecutorService executor = Executors.newSingleThreadExecutor();
	private SetupConnection connection;
	private HmacProfile profile;
	private String profileId;
	private long sessionGeneration;
	private boolean verifyOnly;
	private boolean working;
	private boolean complete;
	private Future<?> task;
	private volatile YubiKey activeKey;
	private volatile boolean cancelled;
	private TextView status;
	private ProgressBar progress;
	private Button retry;

	@Override protected void onCreate(Bundle state) {
		super.onCreate(state);
		getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
		setContentView(R.layout.activity_key_operation);
		VaultUi.app(this).listen(this);
		status = findViewById(R.id.operationStatus);
		progress = findViewById(R.id.operationProgress);
		retry = findViewById(R.id.operationRetry);
		findViewById(R.id.operationDone).setOnClickListener(view -> finish());
		retry.setOnClickListener(view -> {
			connection.stop();
			connection = new SetupConnection(this, this);
			status.setText(R.string.setup_connect_key);
			retry.setVisibility(View.GONE);
			progress.setVisibility(View.VISIBLE);
			connection.start();
			connection.resumeNfc();
		});
		profileId = getIntent().getStringExtra(PROFILE_ID);
		try {
			synchronized (VaultSession.class) {
				final HmacProfile preview = VaultSession.copyProfile(profileId);
				try { ((TextView) findViewById(R.id.operationProfile)).setText(getString(R.string.profile_summary, preview.getLabel(), preview.getSlot())); }
				finally { preview.destroy(); }
				sessionGeneration = VaultSession.generation();
			}
		} catch (IllegalStateException e) { status.setText(R.string.vault_unlock_first); progress.setVisibility(View.GONE); complete = true; return; }
		verifyOnly = getIntent().getBooleanExtra(VERIFY_ONLY, false);
		((TextView) findViewById(R.id.operationTitle)).setText(verifyOnly ? R.string.verify_key : R.string.configure_key);
		connection = new SetupConnection(this, this);
	}

	@Override protected void onStart() { super.onStart(); if (connection != null && !working && !complete) connection.start(); }
	@Override protected void onResume() { super.onResume(); if (connection != null && !working && !complete) connection.resumeNfc(); }
	@Override protected void onPause() { if (connection != null) connection.pauseNfc(); super.onPause(); }
	@Override protected void onStop() { if (connection != null) connection.stop(); cancelOperation(); super.onStop(); }

	@Override public void connected(final YubiKey key) {
		if (isFinishing() || isDestroyed() || working || complete) { key.close(); return; }
		try {
			synchronized (VaultSession.class) {
				if (VaultSession.generation() != sessionGeneration) throw new IllegalStateException("Vault changed");
				profile = VaultSession.copyProfile(profileId);
			}
		} catch (IllegalStateException e) {
			key.close(); connection.stop(); complete = true; progress.setVisibility(View.GONE); status.setText(R.string.vault_unlock_first); return;
		}
		connection.stopUsb();
		working = true;
		activeKey = key;
		status.setText(R.string.setup_working);
		findViewById(R.id.operationDone).setEnabled(false);
		getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
		task = executor.submit(() -> {
			int message;
			byte[] secret = null;
			try {
				if (cancelled || Thread.currentThread().isInterrupted()) throw new IllegalStateException("Operation cancelled");
				secret = profile.getSecret();
				final Slot slot = profile.getSlot() == 1 ? Slot.CHALLENGE_HMAC_1 : Slot.CHALLENGE_HMAC_2;
				if (verifyOnly) message = HmacKeyProvisioner.verify(key, slot, secret) ? R.string.setup_verified : R.string.setup_mismatch;
				else if (key.isSlotConfigured(slot)) message = R.string.setup_slot_occupied;
				else { HmacKeyProvisioner.configureAndVerify(key, slot, secret, profile.isTouchRequired()); message = R.string.setup_configured; }
			} catch (Exception e) {
				// Device failures must not discard the already saved recovery profile.
				message = R.string.setup_failed;
			} finally { if (secret != null) Arrays.fill(secret, (byte) 0); profile.destroy(); key.close(); activeKey = null; }
			final int resultMessage = message;
			runOnUiThread(() -> {
				if (isDestroyed()) return;
				working = false;
				complete = true;
				connection.pauseNfc();
				progress.setVisibility(View.GONE);
				status.setText(cancelled ? R.string.setup_failed : resultMessage);
				findViewById(R.id.operationDone).setEnabled(true);
				getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
			});
		});
	}

	@Override public void error(int message) { status.setText(message); retry.setVisibility(View.VISIBLE); progress.setVisibility(View.GONE); }
	@Override public void onUserInteraction() { super.onUserInteraction(); VaultUi.app(this).userActivity(); }
	@Override public void onVaultLocked() {
		if (connection != null) connection.stop();
		cancelOperation(); complete = true;
		status.setText(R.string.vault_unlock_first); progress.setVisibility(View.GONE); retry.setVisibility(View.GONE);
	}
	@Override public void onBackPressed() { if (!working) super.onBackPressed(); }
	private void cancelOperation() {
		if (!working) return;
		cancelled = true;
		complete = true;
		if (task != null) task.cancel(true);
		final YubiKey key = activeKey;
		if (key != null) key.close();
		if (profile != null) profile.destroy();
		status.setText(R.string.setup_failed);
		progress.setVisibility(View.GONE);
		working = false;
		findViewById(R.id.operationDone).setEnabled(true);
		getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
	}
	@Override protected void onDestroy() {
		VaultUi.app(this).unlisten(this);
		if (connection != null) connection.stop();
		cancelOperation();
		executor.shutdown();
		if (profile != null) profile.destroy();
		super.onDestroy();
	}
}
