package net.pp3345.ykdroid;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.IBinder;

/**
 * Foreground service keeping the rootless Wireless USB (Wi-Fi + Bluetooth) YubiKey server
 * alive across app switches and posting high-priority approval prompts when backgrounded.
 */
public final class WirelessUsbService extends Service {
	public static final String ACTION_START = "net.pp3345.ykdroid.WIRELESS_USB_START";
	public static final String ACTION_STOP = "net.pp3345.ykdroid.WIRELESS_USB_STOP";
	public static final String ACTION_UPDATE = "net.pp3345.ykdroid.WIRELESS_USB_UPDATE";
	public static final String ACTION_APPROVAL = "net.pp3345.ykdroid.WIRELESS_USB_APPROVAL";
	public static final String ACTION_CLEAR_APPROVAL = "net.pp3345.ykdroid.WIRELESS_USB_CLEAR_APPROVAL";
	public static final String EXTRA_TEXT = "text";

	private static final String CHANNEL_STATUS = "wireless_usb_status";
	private static final String CHANNEL_APPROVAL = "wireless_usb_approval";
	private static final int NOTIF_STATUS_ID = 4101;
	private static final int NOTIF_APPROVAL_ID = 4102;

	public static void startForegroundService(Context context, String statusText) {
		Intent intent = new Intent(context, WirelessUsbService.class)
				.setAction(ACTION_START)
				.putExtra(EXTRA_TEXT, statusText);
		if (Build.VERSION.SDK_INT >= 26) {
			context.startForegroundService(intent);
		} else {
			context.startService(intent);
		}
	}

	public static void updateStatus(Context context, String statusText) {
		try {
			Intent intent = new Intent(context, WirelessUsbService.class)
					.setAction(ACTION_UPDATE)
					.putExtra(EXTRA_TEXT, statusText);
			context.startService(intent);
		} catch (RuntimeException ignored) { }
	}

	public static void notifyApprovalNeeded(Context context, String detailText) {
		try {
			Intent intent = new Intent(context, WirelessUsbService.class)
					.setAction(ACTION_APPROVAL)
					.putExtra(EXTRA_TEXT, detailText);
			context.startService(intent);
		} catch (RuntimeException ignored) { }
	}

	public static void clearApprovalNotification(Context context) {
		try {
			NotificationManager nm = (NotificationManager) context.getSystemService(NOTIFICATION_SERVICE);
			if (nm != null) nm.cancel(NOTIF_APPROVAL_ID);
		} catch (RuntimeException ignored) { }
	}

	public static void stopService(Context context) {
		clearApprovalNotification(context);
		try {
			context.stopService(new Intent(context, WirelessUsbService.class));
		} catch (RuntimeException ignored) { }
	}

	@Override
	public IBinder onBind(Intent intent) {
		return null;
	}

	@Override
	public void onCreate() {
		super.onCreate();
		ensureChannels();
	}

	@Override
	public int onStartCommand(Intent intent, int flags, int startId) {
		String action = intent == null ? null : intent.getAction();
		if (ACTION_STOP.equals(action)) {
			if (getApplication() instanceof YkDroidApplication) {
				((YkDroidApplication) getApplication()).wirelessUsb().stop(R.string.wireless_usb_stopped);
			}
			clearApprovalNotification(this);
			stopForeground(true);
			stopSelf();
			return START_NOT_STICKY;
		}
		if (ACTION_CLEAR_APPROVAL.equals(action)) {
			clearApprovalNotification(this);
			return START_NOT_STICKY;
		}
		if (ACTION_APPROVAL.equals(action)) {
			String text = intent.getStringExtra(EXTRA_TEXT);
			showApprovalNotification(text);
			return START_NOT_STICKY;
		}

		String text = intent == null ? null : intent.getStringExtra(EXTRA_TEXT);
		if (text == null || text.isEmpty()) {
			text = getString(R.string.wireless_usb_notif_active);
		}
		Notification notif = buildStatusNotification(text);
		startForeground(NOTIF_STATUS_ID, notif);
		return START_NOT_STICKY;
	}

	@Override
	public void onDestroy() {
		clearApprovalNotification(this);
		super.onDestroy();
	}

	private void ensureChannels() {
		if (Build.VERSION.SDK_INT < 26) return;
		NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
		if (nm == null) return;
		NotificationChannel statusChannel = new NotificationChannel(
				CHANNEL_STATUS,
				getString(R.string.wireless_usb_title),
				NotificationManager.IMPORTANCE_LOW);
		statusChannel.setShowBadge(false);
		nm.createNotificationChannel(statusChannel);

		NotificationChannel approvalChannel = new NotificationChannel(
				CHANNEL_APPROVAL,
				getString(R.string.wireless_usb_notif_approval_channel),
				NotificationManager.IMPORTANCE_HIGH);
		approvalChannel.setLockscreenVisibility(Notification.VISIBILITY_PUBLIC);
		nm.createNotificationChannel(approvalChannel);
	}

	private Notification buildStatusNotification(String contentText) {
		int piFlags = PendingIntent.FLAG_UPDATE_CURRENT
				| (Build.VERSION.SDK_INT >= 23 ? PendingIntent.FLAG_IMMUTABLE : 0);
		Intent openIntent = new Intent(this, WirelessUsbActivity.class)
				.addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
		PendingIntent openPi = PendingIntent.getActivity(this, 1, openIntent, piFlags);

		Intent stopIntent = new Intent(this, WirelessUsbService.class).setAction(ACTION_STOP);
		PendingIntent stopPi = PendingIntent.getService(this, 2, stopIntent, piFlags);

		Notification.Builder b = Build.VERSION.SDK_INT >= 26
				? new Notification.Builder(this, CHANNEL_STATUS)
				: new Notification.Builder(this);
		b.setSmallIcon(R.drawable.vault_ic_wireless)
				.setContentTitle(getString(R.string.wireless_usb_title))
				.setContentText(contentText)
				.setOngoing(true)
				.setContentIntent(openPi)
				.addAction(0, getString(R.string.wireless_usb_stop), stopPi);
		return b.build();
	}

	private void showApprovalNotification(String detailText) {
		NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
		if (nm == null) return;
		int piFlags = PendingIntent.FLAG_UPDATE_CURRENT
				| (Build.VERSION.SDK_INT >= 23 ? PendingIntent.FLAG_IMMUTABLE : 0);
		Intent openIntent = new Intent(this, WirelessUsbActivity.class)
				.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
		PendingIntent openPi = PendingIntent.getActivity(this, 3, openIntent, piFlags);

		Notification.Builder b = Build.VERSION.SDK_INT >= 26
				? new Notification.Builder(this, CHANNEL_APPROVAL)
				: new Notification.Builder(this);
		b.setSmallIcon(R.drawable.vault_ic_wireless)
				.setContentTitle(getString(R.string.passkey_confirm_title))
				.setContentText(detailText != null ? detailText : getString(R.string.usb_emulation_waiting_approval))
				.setAutoCancel(true)
				.setContentIntent(openPi);
		if (Build.VERSION.SDK_INT < 26) {
			b.setPriority(Notification.PRIORITY_HIGH);
		}
		nm.notify(NOTIF_APPROVAL_ID, b.build());
	}
}
