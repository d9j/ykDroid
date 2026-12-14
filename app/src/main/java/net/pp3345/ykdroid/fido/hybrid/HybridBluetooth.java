package net.pp3345.ykdroid.fido.hybrid;

import android.annotation.SuppressLint;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothManager;
import android.bluetooth.le.AdvertiseCallback;
import android.bluetooth.le.AdvertiseData;
import android.bluetooth.le.AdvertiseSettings;
import android.bluetooth.le.BluetoothLeAdvertiser;
import android.content.Context;
import android.os.ParcelUuid;

import java.io.IOException;
import java.util.UUID;

/** Only publishes the session's encrypted proximity proof; never a passkey or identity. */
public final class HybridBluetooth implements AutoCloseable {
    private static final ParcelUuid SERVICE = new ParcelUuid(UUID.fromString("0000fff9-0000-1000-8000-00805f9b34fb"));
    public interface Listener { void onFailure(String message); }
    private final Context context;
    private final Listener listener;
    private BluetoothLeAdvertiser advertiser;
    private AdvertiseCallback callback;

    public HybridBluetooth(Context context, Listener listener) { this.context = context; this.listener = listener; }

    @SuppressLint("MissingPermission")
    public synchronized void start(byte[] data) throws IOException {
        close();
        if (data == null || data.length != 20) throw new IOException("Invalid proximity proof");
        BluetoothManager manager = (BluetoothManager) context.getSystemService(Context.BLUETOOTH_SERVICE);
        BluetoothAdapter adapter = manager == null ? null : manager.getAdapter();
        if (adapter == null || !adapter.isEnabled()) throw new IOException("Turn on Bluetooth and retry");
        advertiser = adapter.getBluetoothLeAdvertiser();
        if (advertiser == null || !adapter.isMultipleAdvertisementSupported())
            throw new IOException("This phone cannot advertise Bluetooth LE");
        AdvertiseSettings settings = new AdvertiseSettings.Builder()
                .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
                .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_MEDIUM)
                .setConnectable(false).setTimeout(180000).build();
        // Fits legacy advertising: 3-byte flags + 4-byte UUID list + 24-byte service data.
        AdvertiseData advert = new AdvertiseData.Builder().addServiceUuid(SERVICE).addServiceData(SERVICE, data)
                .setIncludeDeviceName(false).setIncludeTxPowerLevel(false).build();
        callback = new AdvertiseCallback() {
            @Override public void onStartFailure(int errorCode) {
                synchronized (HybridBluetooth.this) {
                    if (callback != this) return;
                    listener.onFailure("Bluetooth advertising failed. Check Bluetooth and retry.");
                }
            }
        };
        advertiser.startAdvertising(settings, advert, callback);
    }

    @Override @SuppressLint("MissingPermission") public synchronized void close() {
        if (advertiser != null && callback != null) {
            try { advertiser.stopAdvertising(callback); } catch (RuntimeException ignored) { }
        }
        advertiser = null;
        callback = null;
    }
}
