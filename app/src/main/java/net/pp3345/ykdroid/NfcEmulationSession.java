package net.pp3345.ykdroid;

import android.os.SystemClock;

import net.pp3345.ykdroid.backup.HmacProfile;
import net.pp3345.ykdroid.fido.CtapAuthenticator;
import net.pp3345.ykdroid.fido.PasskeyVault;
import net.pp3345.ykdroid.nfc.NfcApduRouter;
import net.pp3345.ykdroid.yubikey.YubiOtpEmulator;

import java.io.IOException;
import java.util.Collections;
import java.util.List;

/**
 * Application-owned NFC hardware key emulation state. Strictly gated behind an explicit,
 * time-bounded user arming window after fresh Android screen-lock authentication.
 * When disarmed, expired, or locked, NFC APDUs receive 6985 (conditions not satisfied).
 */
public final class NfcEmulationSession {
	public static final long DEFAULT_ARM_DURATION_MS = 60_000L;

	public interface Listener {
		void onNfcActivity(int statusStringRes);
		void onDisarmed();
	}

	private static final byte[] SW_CONDITIONS_NOT_SATISFIED = new byte[]{0x69, (byte) 0x85};
	private final YkDroidApplication application;
	private long appGeneration;
	private long vaultGeneration;
	private long deadlineMs;
	private CtapAuthenticator authenticator;
	private NfcApduRouter router;
	private Listener listener;

	NfcEmulationSession(final YkDroidApplication application) {
		this.application = application;
	}

	/** Arms NFC FIDO2 + YubiKey OTP emulation for {@code durationMs} after fresh device auth. */
	synchronized boolean arm(final long durationMs, final Listener statusListener) {
		application.checkExpiry();
		if (!application.vaultOpen()) return false;
		disarmLocked(false);
		final long appGen = application.sessionGeneration();
		final long vaultGen = VaultSession.generation();
		final PasskeyVault vault = application.passkeys();
		final CtapAuthenticator auth = new CtapAuthenticator(
				vault, application.hardwareCredentials(), Collections.singletonList("nfc"), true);
		final YubiOtpEmulator otp = new YubiOtpEmulator(new YubiOtpEmulator.SlotProvider() {
			@Override public boolean isConfigured(final int slot) {
				synchronized (NfcEmulationSession.this) {
					return isValidLocked(appGen, vaultGen) && findHmacProfileForSlot(slot) != null;
				}
			}
			@Override public byte[] computeHmac(final int slot, final byte[] challenge) throws IOException {
				final String profileId;
				synchronized (NfcEmulationSession.this) {
					if (!isValidLocked(appGen, vaultGen)) return null;
					profileId = findHmacProfileForSlot(slot);
				}
				if (profileId == null) return null;
				final byte[] result = SavedKeyResponder.respond(profileId, challenge, vaultGen);
				notifyActivity(R.string.nfc_emulation_otp_answered);
				return result;
			}
		});
		appGeneration = appGen;
		vaultGeneration = vaultGen;
		deadlineMs = SystemClock.elapsedRealtime() + Math.max(5_000L, durationMs);
		authenticator = auth;
		listener = statusListener;
		router = new NfcApduRouter(command -> handleFido(vault, auth, appGen, vaultGen, command), otp);
		return true;
	}

	/** Immediately stops NFC emulation and clears all in-memory routing/assertion state. */
	public synchronized void disarm() {
		disarmLocked(true);
	}

	synchronized boolean isArmed() {
		if (router == null) return false;
		if (!isValidLocked(appGeneration, vaultGeneration)) {
			disarmLocked(true);
			return false;
		}
		return true;
	}

	synchronized long remainingMs() {
		if (!isArmed()) return 0;
		return Math.max(0, deadlineMs - SystemClock.elapsedRealtime());
	}

	public byte[] processApdu(final byte[] apdu) {
		final NfcApduRouter activeRouter;
		synchronized (this) {
			if (router == null || !isValidLocked(appGeneration, vaultGeneration)) {
				disarmLocked(true);
				return SW_CONDITIONS_NOT_SATISFIED.clone();
			}
			activeRouter = router;
		}
		return activeRouter.process(apdu);
	}

	public synchronized void onDeactivated() {
		if (router != null) router.reset();
		if (authenticator != null) authenticator.cancel();
	}

	private byte[] handleFido(final PasskeyVault vault, final CtapAuthenticator auth,
							  final long expectedAppGen, final long expectedVaultGen,
							  final byte[] command) {
		synchronized (this) {
			if (!isValidLocked(expectedAppGen, expectedVaultGen)) {
				disarmLocked(true);
				return new byte[]{0x27}; // CTAP2_ERR_OPERATION_DENIED
			}
		}
		final int code = command.length == 0 ? -1 : (command[0] & 0xff);
		boolean needsApproval = false;
		if (code == 1) {
			needsApproval = true;
		} else if (code == 2) {
			try {
				needsApproval = auth.inspect(command).requiresUserPresence();
			} catch (IOException ignored) {
				needsApproval = false;
			}
		}
		final CtapAuthenticator.Approval approval = needsApproval
				? CtapAuthenticator.Approval.afterSystemDeviceAuthentication(command) : null;
		final byte[] response;
		synchronized (vault) {
			if (!application.vaultOpen() || application.sessionGeneration() != expectedAppGen) {
				return new byte[]{0x27};
			}
			response = auth.handle(command, approval);
		}
		if (response.length > 0 && response[0] == 0) {
			if (code == 1) notifyActivity(R.string.nfc_emulation_created);
			else if ((code == 2 && needsApproval) || code == 8) notifyActivity(R.string.nfc_emulation_signed_in);
			else if (code == 4) notifyActivity(R.string.nfc_emulation_reader_detected);
		}
		return response;
	}

	private boolean isValidLocked(final long expectedAppGen, final long expectedVaultGen) {
		if (router == null || SystemClock.elapsedRealtime() >= deadlineMs) return false;
		application.checkExpiry();
		return application.vaultOpen()
				&& application.sessionGeneration() == expectedAppGen
				&& VaultSession.isUnlocked()
				&& VaultSession.generation() == expectedVaultGen;
	}

	private void disarmLocked(final boolean notify) {
		if (router != null) router.reset();
		if (authenticator != null) authenticator.cancel();
		final Listener previous = listener;
		appGeneration = 0;
		vaultGeneration = 0;
		deadlineMs = 0;
		authenticator = null;
		router = null;
		listener = null;
		if (notify && previous != null) previous.onDisarmed();
	}

	private void notifyActivity(final int statusRes) {
		final Listener current;
		synchronized (this) { current = listener; }
		if (current != null) current.onNfcActivity(statusRes);
	}

	private static String findHmacProfileForSlot(final int slot) {
		if (!VaultSession.isUnlocked()) return null;
		final List<HmacProfile> profiles = VaultSession.profiles();
		for (HmacProfile profile : profiles) {
			if (profile.getSlot() == slot) return profile.getId();
		}
		return null;
	}
}
