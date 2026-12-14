package net.pp3345.ykdroid;

import android.app.Activity;
import android.app.Application;
import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import net.pp3345.ykdroid.fido.PasskeyVault;
import net.pp3345.ykdroid.fido.AndroidHardwareCredentialProvider;
import net.pp3345.ykdroid.fido.HardwareCredentialProvider;
import net.pp3345.ykdroid.backup.KeyVaultStore;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.HashMap;
import java.util.Map;
import java.util.IdentityHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** Owns unlocked vaults across screens; only the timeout preference persists. */
public final class YkDroidApplication extends Application implements Application.ActivityLifecycleCallbacks {
	interface LockListener { void onVaultLocked(); }
	private final Handler handler = new Handler(Looper.getMainLooper());
	private final ExecutorService vaultWorker = Executors.newSingleThreadExecutor();
	private final List<LockListener> listeners = new ArrayList<>();
	private PasskeyVault passkeys;
	private HardwareCredentialProvider hardwareCredentials;
	private SharedVault shared;
	private DeviceUnlockStore deviceUnlock;
	private NfcEmulationSession nfcEmulation;
	private WirelessUsbSession wirelessUsb;
	private VaultTimeout timeout;
	private volatile long generation;
	private volatile boolean passkeysOpen;
	private volatile boolean passkeysExist;
	private final AppAccessGate accessGate = new AppAccessGate();
	private final Map<Integer, Integer> taskActivities = new HashMap<>();
	private final Map<Activity, Integer> activityTasks = new IdentityHashMap<>();
	private final Map<Integer, VaultAccessActivity> accessActivities = new HashMap<>();
	private Activity resumedActivity;
	private final Runnable expire = () -> {
		if (timeout.expired(SystemClock.elapsedRealtime())) lockVaults(); else schedule();
	};

	@Override public void onCreate() {
		super.onCreate();
		timeout = new VaultTimeout(timeoutDuration());
		hardwareCredentials = new AndroidHardwareCredentialProvider();
		passkeys = new PasskeyVault(getNoBackupFilesDir(), hardwareCredentials);
		deviceUnlock = new DeviceUnlockStore(this);
		nfcEmulation = new NfcEmulationSession(this);
		wirelessUsb = new WirelessUsbSession(this);
		passkeysExist = passkeys.exists();
		final KeyVaultStore profileStore = new KeyVaultStore(this);
		shared = new SharedVault(new MasterPasswordStore(getNoBackupFilesDir()), passkeys, new SharedVault.ProfileStore() {
			@Override public boolean exists() { return profileStore.exists(); }
			@Override public byte[] readEncrypted() throws IOException { return profileStore.readEncrypted(); }
			@Override public void saveEncrypted(byte[] bytes) throws IOException { profileStore.saveEncrypted(bytes); }
		});
		registerActivityLifecycleCallbacks(this);
	}
	PasskeyVault passkeys() { return passkeys; }
	HardwareCredentialProvider hardwareCredentials() { return hardwareCredentials; }
	SharedVault sharedVault() { return shared; }
	DeviceUnlockStore deviceUnlock() { return deviceUnlock; }
	public NfcEmulationSession nfcEmulation() { return nfcEmulation; }
	public WirelessUsbSession wirelessUsb() { return wirelessUsb; }
	boolean hasSharedVault() { return shared.exists(); }
	boolean vaultOpen() { return passkeysOpen && shared.isUnlocked(); }
	ExecutorService vaultWorker() { return vaultWorker; }
	long sessionGeneration() { return generation; }
	boolean passkeysOpen() { return vaultOpen(); }
	boolean hasPasskeyVault() { return passkeysExist; }
	void markPasskeysExist() { passkeysExist = true; }
	void listen(LockListener listener) { listeners.add(listener); }
	void unlisten(LockListener listener) { listeners.remove(listener); }
	long timeoutDuration() {
		long saved = getSharedPreferences("vault_settings", MODE_PRIVATE).getLong("idle_timeout", VaultTimeout.DEFAULT_DURATION);
		for (long choice : VaultTimeout.DURATIONS) if (choice == saved) return saved;
		return VaultTimeout.DEFAULT_DURATION;
	}
	void setTimeoutDuration(long duration) {
		checkExpiry(); timeout.setDuration(duration);
		getSharedPreferences("vault_settings", MODE_PRIVATE).edit().putLong("idle_timeout", duration).apply();
		timeout.touch(SystemClock.elapsedRealtime()); schedule();
	}
	void passkeysUnlocked(long expected) {
		if (expected != generation || !shared.isUnlocked()) return;
		passkeysExist = true;
		passkeysOpen = true; timeout.unlock(SystemClock.elapsedRealtime()); schedule();
	}
	void recoveryUnlocked(long expected) {
		handler.post(() -> {
			if (!vaultOpen() || VaultSession.generation() != expected || !VaultSession.isUnlocked()) return;
			timeout.unlock(SystemClock.elapsedRealtime()); schedule();
		});
	}
	void userActivity() {
		checkExpiry(); timeout.touch(SystemClock.elapsedRealtime()); schedule();
	}
	void checkExpiry() { if (timeout.expired(SystemClock.elapsedRealtime())) lockVaults(); }
	private void schedule() {
		handler.removeCallbacks(expire);
		long remaining = timeout.remaining(SystemClock.elapsedRealtime());
		if (remaining >= 0) handler.postDelayed(expire, remaining);
	}
	void lockVaults() {
		generation++; shared.invalidate(); passkeysOpen = false; timeout.lock(); handler.removeCallbacks(expire);
		if (nfcEmulation != null) nfcEmulation.disarm();
		if (wirelessUsb != null && wirelessUsb.isActive()) wirelessUsb.stop(R.string.wireless_usb_locked);
		VaultSession.lock();
		// Do not wait on a PBKDF2 operation from the main thread.
		vaultWorker.execute(() -> shared.lock());
		for (LockListener listener : new ArrayList<>(listeners)) listener.onVaultLocked();
		if (resumedActivity != null) requestAppAccess(resumedActivity);
	}

	/** Normal app screens share one entry prompt; request-specific flows are excluded. */
	void requestAppAccess(Activity activity) {
		if (Looper.myLooper() != Looper.getMainLooper()) {
			handler.post(() -> { if (resumedActivity == activity) requestAppAccess(activity); });
			return;
		}
		if (activity.isFinishing() || activity.isDestroyed()) return;
		checkExpiry();
		if (!AppAccessGate.protects(activity.getClass().getSimpleName()) || vaultOpen()) return;
		VaultAccessActivity existing = accessActivities.get(activity.getTaskId());
		if (existing != null) {
			if (existing == resumedActivity || existing.isFinishing() || existing.isDestroyed()) return;
			// A second launcher intent can put Home above an existing prompt. Restore
			// that prompt instead of leaving a locked screen visible or stacking one.
			activity.startActivity(new Intent(activity, VaultAccessActivity.class)
					.putExtra(VaultAccessActivity.ENTRY, true)
					.addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP));
			return;
		}
		if (!accessGate.request(activity.getClass().getSimpleName(), vaultOpen(), activity.getTaskId())) return;
		try {
			activity.startActivity(new Intent(activity, VaultAccessActivity.class)
					.putExtra(VaultAccessActivity.ENTRY, true).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP));
		} catch (RuntimeException failure) { accessGate.launchFailed(activity.getTaskId()); throw failure; }
	}
	boolean activeAccess(VaultAccessActivity activity) { return accessActivities.get(activity.getTaskId()) == activity; }
	void cancelAppAccess(VaultAccessActivity activity) {
		int task = activity.getTaskId();
		accessGate.cancelEntry(task);
		// Invalidate any password operation before the app task is closed.
		lockVaults();
		for (Activity candidate : new ArrayList<>(activityTasks.keySet())) {
			Integer candidateTask = activityTasks.get(candidate);
			if (candidateTask != null && candidateTask == task && candidate.isTaskRoot()) {
				candidate.finishAndRemoveTask();
				return;
			}
		}
		// A caller-owned task has a root outside this application. Finish only
		// our activity affinity rather than removing the caller's task.
		activity.finishAffinity();
	}

	@Override public void onActivityStarted(Activity activity) {
		checkExpiry();
		requestAppAccess(activity);
	}
	@Override public void onActivityResumed(Activity activity) {
		resumedActivity = activity;
		userActivity();
		requestAppAccess(activity);
	}
	@Override public void onActivityStopped(Activity activity) {
		schedule();
	}
	@Override public void onActivityCreated(Activity activity, Bundle state) {
		int task = activity.getTaskId();
		activityTasks.put(activity, task);
		taskActivities.put(task, taskActivities.containsKey(task) ? taskActivities.get(task) + 1 : 1);
		if (activity instanceof VaultAccessActivity) {
			if (accessGate.authenticationOpened(task)) accessActivities.put(task, (VaultAccessActivity) activity);
			else activity.finish();
		}
	}
	@Override public void onActivityPaused(Activity activity) { if (resumedActivity == activity) resumedActivity = null; }
	@Override public void onActivitySaveInstanceState(Activity activity, Bundle state) { }
	@Override public void onActivityDestroyed(Activity activity) {
		if (resumedActivity == activity) resumedActivity = null;
		Integer recordedTask = activityTasks.remove(activity);
		int task = recordedTask != null ? recordedTask : activity.getTaskId();
		if (accessActivities.get(task) == activity) { accessActivities.remove(task); accessGate.authenticationClosed(task); }
		Integer count = taskActivities.get(task);
		if (count != null && count > 1) taskActivities.put(task, count - 1);
		else { taskActivities.remove(task); accessGate.taskDestroyed(task); }
		if (resumedActivity != null) requestAppAccess(resumedActivity);
	}
}
