package net.pp3345.ykdroid;

import android.app.Activity;
import android.app.Dialog;
import android.os.Build;

/** Computer connection methods for using this phone as a security key. */
final class EmulateKeySheet {
    private EmulateKeySheet() { }

    static Dialog show(Activity activity) {
        boolean qrAvailable = Build.VERSION.SDK_INT >= 33;
        return KeyMethodSheet.show(activity, R.string.home_use_key, R.string.emulate_key_help,
                new KeyMethodSheet.Method(R.string.emulate_key_usb,
                        qrAvailable ? R.string.emulate_key_usb_help : R.string.add_key_qr_unavailable,
                        R.drawable.vault_ic_usb, qrAvailable,
                        () -> activity.startActivity(new android.content.Intent(activity, UsbEmulationActivity.class))),
                new KeyMethodSheet.Method(R.string.add_key_qr,
                        qrAvailable ? R.string.emulate_key_qr_help : R.string.add_key_qr_unavailable,
                        R.drawable.vault_ic_qr, qrAvailable,
                        () -> VaultUi.open(activity, PasskeyActivity.class, VaultUi.SCAN)));
    }
}
