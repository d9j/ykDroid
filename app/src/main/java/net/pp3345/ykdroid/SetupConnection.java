package net.pp3345.ykdroid;

import android.app.Activity;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.hardware.usb.UsbDevice;
import android.hardware.usb.UsbDeviceConnection;
import android.hardware.usb.UsbManager;
import android.nfc.NfcAdapter;
import android.nfc.Tag;
import android.nfc.tech.IsoDep;
import android.os.Build;

import net.pp3345.ykdroid.yubikey.NfcYubiKey;
import net.pp3345.ykdroid.yubikey.UsbYubiKey;

import java.util.HashSet;
import java.util.Set;

/** Discovery for setup, scoped explicitly to the owning screen's lifecycle. */
final class SetupConnection extends BroadcastReceiver implements NfcAdapter.ReaderCallback {
	interface Listener {
		void connected(YubiKey key);
		void error(int message);
	}

	private static final String PERMISSION = "net.pp3345.ykdroid.SETUP_USB_PERMISSION";
	private final Activity activity;
	private final Listener listener;
	private final UsbManager usb;
	private final NfcAdapter nfc;
	private final Set<String> attempted = new HashSet<>();
	private boolean registered;
	private boolean readerEnabled;
	private boolean delivered;
	private UsbDevice pending;

	SetupConnection(Activity activity, Listener listener) {
		this.activity = activity;
		this.listener = listener;
		usb = (UsbManager) activity.getSystemService(Context.USB_SERVICE);
		nfc = NfcAdapter.getDefaultAdapter(activity);
	}

	void start() {
		if (delivered || registered) return;
		final IntentFilter filter = new IntentFilter(PERMISSION);
		filter.addAction(UsbManager.ACTION_USB_DEVICE_ATTACHED);
		if (Build.VERSION.SDK_INT >= 33) activity.registerReceiver(this, filter, Context.RECEIVER_NOT_EXPORTED);
		else activity.registerReceiver(this, filter);
		registered = true;
		if (usb != null) for (UsbDevice device : usb.getDeviceList().values()) inspect(device);
	}

	void resumeNfc() {
		if (!delivered && nfc != null && nfc.isEnabled()) {
			nfc.enableReaderMode(activity, this, NfcAdapter.FLAG_READER_NFC_A | NfcAdapter.FLAG_READER_NFC_B | NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK, null);
			readerEnabled = true;
		}
	}

	void pauseNfc() {
		if (readerEnabled) nfc.disableReaderMode(activity);
		readerEnabled = false;
	}

	void stop() {
		pauseNfc();
		stopUsb();
	}

	void stopUsb() {
		if (registered) activity.unregisterReceiver(this);
		registered = false;
	}

	@Override public void onReceive(Context context, Intent intent) {
		if (delivered) return;
		if (PERMISSION.equals(intent.getAction())) {
			final UsbDevice target = pending;
			pending = null;
			if (target == null || usb == null) return;
			final UsbDevice current = usb.getDeviceList().get(target.getDeviceName());
			if (current != null && usb.hasPermission(current)) inspect(current);
			else listener.error(R.string.setup_permission_denied);
		} else if (UsbManager.ACTION_USB_DEVICE_ATTACHED.equals(intent.getAction())) {
			inspect((UsbDevice) intent.getParcelableExtra(UsbManager.EXTRA_DEVICE));
		}
	}

	private void inspect(UsbDevice device) {
		if (delivered || usb == null || device == null || device.getVendorId() != UsbYubiKey.YUBICO_USB_VENDOR_ID) return;
		if (usb.hasPermission(device)) {
			final UsbDeviceConnection connection = usb.openDevice(device);
			if (connection == null) { listener.error(R.string.setup_connection_failed); return; }
			delivered = true;
			listener.connected(new UsbYubiKey(device, connection));
		} else if (pending == null && attempted.add(device.getDeviceName())) {
			pending = device;
			final Intent intent = new Intent(PERMISSION).setPackage(activity.getPackageName());
			final PendingIntent permission = PendingIntent.getBroadcast(activity, device.getDeviceId(), intent,
					PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
			usb.requestPermission(device, permission);
		}
	}

	@Override public void onTagDiscovered(Tag tag) {
		final IsoDep isoDep = IsoDep.get(tag);
		if (isoDep == null) return;
		activity.runOnUiThread(() -> {
			if (delivered || !readerEnabled || activity.isFinishing() || activity.isDestroyed()) return;
			delivered = true;
			listener.connected(new NfcYubiKey(isoDep));
		});
	}
}
