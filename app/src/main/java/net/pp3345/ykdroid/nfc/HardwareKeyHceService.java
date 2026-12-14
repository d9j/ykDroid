package net.pp3345.ykdroid.nfc;

import android.app.Application;
import android.nfc.cardemulation.HostApduService;
import android.os.Bundle;

import net.pp3345.ykdroid.YkDroidApplication;

/**
 * Android Host Card Emulation (HCE) service exposing ykDroid as an NFC FIDO2 and
 * YubiKey HMAC-SHA1 hardware security key without requiring root access.
 */
public final class HardwareKeyHceService extends HostApduService {
	private static final byte[] SW_CONDITIONS_NOT_SATISFIED = new byte[]{0x69, (byte) 0x85};

	@Override
	public byte[] processCommandApdu(final byte[] commandApdu, final Bundle extras) {
		final Application app = getApplication();
		if (!(app instanceof YkDroidApplication)) return SW_CONDITIONS_NOT_SATISFIED.clone();
		return ((YkDroidApplication) app).nfcEmulation().processApdu(commandApdu);
	}

	@Override
	public void onDeactivated(final int reason) {
		final Application app = getApplication();
		if (app instanceof YkDroidApplication) {
			((YkDroidApplication) app).nfcEmulation().onDeactivated();
		}
	}
}
