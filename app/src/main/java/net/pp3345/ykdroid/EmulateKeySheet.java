package net.pp3345.ykdroid;

import android.app.Activity;
import android.app.Dialog;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Build;

/** Computer connection methods for using this phone as a security key. */
final class EmulateKeySheet {
    private EmulateKeySheet() { }

    static Dialog show(Activity activity) {
        boolean usbAvailable = Build.VERSION.SDK_INT >= 26;
        boolean qrAvailable = Build.VERSION.SDK_INT >= 33;
        boolean nfcAvailable = activity.getPackageManager()
                .hasSystemFeature(PackageManager.FEATURE_NFC_HOST_CARD_EMULATION);
        return KeyMethodSheet.show(activity, R.string.home_use_key, R.string.emulate_key_help,
                new KeyMethodSheet.Method(R.string.emulate_key_wireless_usb,
                        R.string.emulate_key_wireless_usb_help,
                        R.drawable.vault_ic_wireless, true,
                        () -> activity.startActivity(new Intent(activity, WirelessUsbActivity.class))),
                new KeyMethodSheet.Method(R.string.emulate_key_usb,
                        usbAvailable ? R.string.emulate_key_usb_help : R.string.usb_emulation_android8,
                        R.drawable.vault_ic_usb, usbAvailable,
                        () -> activity.startActivity(new Intent(activity, UsbEmulationActivity.class))),
                new KeyMethodSheet.Method(R.string.emulate_key_nfc,
                        nfcAvailable ? R.string.emulate_key_nfc_help : R.string.emulate_key_nfc_unavailable,
                        R.drawable.vault_ic_nfc, nfcAvailable,
                        () -> activity.startActivity(new Intent(activity, NfcEmulationActivity.class))),
                new KeyMethodSheet.Method(R.string.add_key_qr,
                        qrAvailable ? R.string.emulate_key_qr_help : R.string.add_key_qr_unavailable,
                        R.drawable.vault_ic_qr, qrAvailable,
                        () -> VaultUi.open(activity, PasskeyActivity.class, VaultUi.SCAN)));
    }
}
