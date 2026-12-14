package net.pp3345.ykdroid;

import android.app.Activity;
import android.app.Dialog;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Build;

/** Ways to create or restore saved keys. */
final class AddKeySheet {
    private AddKeySheet() { }

    static Dialog show(Activity activity) {
        boolean usbAvailable = Build.VERSION.SDK_INT >= 26;
        boolean qrAvailable = Build.VERSION.SDK_INT >= 33;
        boolean nfcAvailable = activity.getPackageManager()
                .hasSystemFeature(PackageManager.FEATURE_NFC_HOST_CARD_EMULATION);
        return KeyMethodSheet.show(activity, R.string.add_key_action, R.string.add_key_help,
                new KeyMethodSheet.Method(R.string.emulate_key_wireless_usb,
                        R.string.add_key_wireless_usb_help,
                        R.drawable.vault_ic_wireless, true,
                        () -> activity.startActivity(new Intent(activity, WirelessUsbActivity.class))),
                new KeyMethodSheet.Method(R.string.emulate_key_usb,
                        usbAvailable ? R.string.add_key_usb_help : R.string.usb_emulation_android8,
                        R.drawable.vault_ic_usb, usbAvailable,
                        () -> activity.startActivity(new Intent(activity, UsbEmulationActivity.class))),
                new KeyMethodSheet.Method(R.string.emulate_key_nfc,
                        nfcAvailable ? R.string.add_key_nfc_help : R.string.emulate_key_nfc_unavailable,
                        R.drawable.vault_ic_nfc, nfcAvailable,
                        () -> activity.startActivity(new Intent(activity, NfcEmulationActivity.class))),
                new KeyMethodSheet.Method(R.string.add_key_qr,
                        qrAvailable ? R.string.add_key_qr_help : R.string.add_key_qr_unavailable,
                        R.drawable.vault_ic_qr, qrAvailable,
                        () -> VaultUi.open(activity, PasskeyActivity.class, VaultUi.SCAN)),
                new KeyMethodSheet.Method(R.string.add_key_create, R.string.add_key_create_help,
                        R.drawable.vault_ic_key, true,
                        () -> VaultUi.open(activity, KeyManagerActivity.class, VaultUi.CREATE)),
                new KeyMethodSheet.Method(R.string.add_key_restore, R.string.add_key_restore_help,
                        R.drawable.vault_ic_backup, true,
                        () -> activity.startActivity(new Intent(activity, BackupCenterActivity.class))));
    }
}
