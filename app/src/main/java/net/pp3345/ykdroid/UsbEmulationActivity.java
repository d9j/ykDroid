package net.pp3345.ykdroid;

import android.annotation.TargetApi;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.KeyguardManager;
import android.content.Intent;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;

import net.pp3345.ykdroid.backup.HmacProfile;
import net.pp3345.ykdroid.fido.CtapAuthenticator;
import net.pp3345.ykdroid.fido.PasskeyVault;
import net.pp3345.ykdroid.fido.HardwareCredentialProvider;
import net.pp3345.ykdroid.fido.usb.CtapHidTransport;
import net.pp3345.ykdroid.fido.usb.RootUsbGadget;
import net.pp3345.ykdroid.yubikey.YubiOtpEmulator;

import java.io.IOException;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

/** Foreground, explicitly started USB hardware security-key session on a rooted phone. */
@TargetApi(26)
public final class UsbEmulationActivity extends Activity implements YkDroidApplication.LockListener {
    private static final int AUTH = 41;
    private static final long ROOT_START_TIMEOUT_MS = 22000;
    private static final long AUTH_BACKGROUND_TIMEOUT_MS = 60000;
    private static final long TRANSIENT_BACKGROUND_TIMEOUT_MS = 15000;
    private static final long SESSION_TIMEOUT_MS = 180000;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final ExecutorService startupWorker = Executors.newSingleThreadExecutor();
    private YkDroidApplication application;
    private ExecutorService vaultWorker;
    private PasskeyVault vault;
    private volatile Session session;
    private Session restoringSession;
    private volatile boolean alive = true;
    private volatile boolean foreground;
    private TextView status;
    private ProgressBar progress;
    private Button start;
    private Button stop;
    private AlertDialog consent;
    private PendingRequest consentRequest;
    private PendingRequest authenticationRequest;
    private boolean awaitingAuthentication;
    private final Runnable expireBackground = () -> stopSession(R.string.usb_emulation_background_stopped);
    private final Runnable expireStartup = () -> stopSession(R.string.usb_emulation_start_failed);
    private final Runnable expireSession = () -> stopSession(R.string.usb_emulation_timeout);
    private final Runnable tick = new Runnable() {
        @Override public void run() {
            Session target = session;
            if (target == null || target.closed || !alive) return;
            try { target.transport.tick(now()); }
            catch (IOException | RuntimeException error) { stopSession(R.string.usb_emulation_connection_failed); return; }
            if (session == target && !target.closed) handler.postDelayed(this, 100);
        }
    };

    /** Each connection gets separate assertion state, including during late worker cleanup. */
    private static final class Session {
        final long appGeneration;
        final long vaultGeneration;
        final long startedAt = now();
        final CtapAuthenticator authenticator;
        final YubiOtpEmulator otpEmulator;
        final AtomicReference<PendingRequest> request = new AtomicReference<>();
        final AtomicBoolean hostDetected = new AtomicBoolean();
        volatile RootUsbGadget gadget;
        CtapHidTransport transport;
        volatile boolean starting = true;
        volatile boolean ready;
        volatile boolean closed;
        boolean completedOperation;

        Session(long appGeneration, long vaultGeneration, PasskeyVault vault,
                HardwareCredentialProvider hardware, YubiOtpEmulator.SlotProvider otpProvider) {
            this.appGeneration = appGeneration;
            this.vaultGeneration = vaultGeneration;
            authenticator = new CtapAuthenticator(vault, hardware, Collections.singletonList("usb"), true);
            otpEmulator = new YubiOtpEmulator(otpProvider);
        }
    }

    /** No borrowed CTAPHID buffer survives its callback. Worker copies are erased separately. */
    private static final class PendingRequest {
        final Session session;
        final CtapHidTransport.Transaction transaction;
        final int commandCode;
        private final byte[] command;
        private volatile boolean invalid;
        private Future<?> work;
        private byte[] response;
        volatile boolean systemApproved;
        volatile boolean silentPreflight;

        PendingRequest(Session session, CtapHidTransport.Transaction transaction, byte[] command) {
            this.session = session;
            this.transaction = transaction;
            this.command = command.clone();
            commandCode = command.length == 0 ? -1 : command[0] & 255;
        }
        synchronized byte[] copyCommand() { return invalid ? null : command.clone(); }
        synchronized void trackWork(Future<?> task) {
            if (invalid) task.cancel(true);
            else work = task;
        }
        synchronized void invalidate() {
            invalid = true;
            Arrays.fill(command, (byte) 0);
            if (response != null) Arrays.fill(response, (byte) 0);
            response = null;
            if (work != null) work.cancel(true);
            work = null;
        }
        synchronized void completed() {
            invalid = true;
            Arrays.fill(command, (byte) 0);
            work = null;
        }
        synchronized boolean publishResponse(byte[] result) {
            if (invalid) return false;
            response = result;
            return true;
        }
        synchronized byte[] takeResponse() {
            byte[] result = response;
            response = null;
            return result;
        }
    }

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        if (Build.VERSION.SDK_INT < 26) {
            TextView message = new TextView(this);
            message.setText(R.string.usb_emulation_android8);
            setContentView(message);
            return;
        }
        application = VaultUi.app(this);
        vaultWorker = application.vaultWorker();
        vault = application.passkeys();
        application.listen(this);
        LinearLayout content = VaultUi.column(this);
        int padding = VaultUi.dp(this, 20);
        content.setPadding(padding, padding, padding, padding);
        LinearLayout instructions = VaultUi.card(this, content, R.string.usb_emulation_title, R.string.usb_emulation_help);
        TextView steps = VaultUi.text(this, getString(R.string.usb_emulation_steps), 15);
        instructions.addView(steps);
        status = VaultUi.text(this, getString(R.string.usb_emulation_idle), 16);
        status.setPadding(VaultUi.dp(this, 4), padding, VaultUi.dp(this, 4), padding);
        status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        content.addView(status);
        progress = new ProgressBar(this);
        content.addView(progress, new LinearLayout.LayoutParams(-1, VaultUi.dp(this, 40)));
        start = VaultUi.action(this, content, R.string.usb_emulation_start, this::startSession);
        stop = VaultUi.action(this, content, R.string.usb_emulation_stop,
                () -> stopSession(R.string.usb_emulation_stopped));
        VaultUi.secondary(stop);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(content);
        VaultUi.attach(this, scroll, getString(R.string.usb_emulation_title), -1, null);
        render();
    }

    @Override protected void onResume() {
        super.onResume();
        foreground = true;
        handler.removeCallbacks(expireBackground);
        if (application != null) {
            application.checkExpiry();
            if (!application.vaultOpen() && session != null) stopSession(R.string.usb_emulation_locked);
        }
        render();
    }

    @Override protected void onPause() {
        foreground = false;
        // Do not tear down USB emulation in onPause(): plugging in USB or rebinding UDC
        // frequently pops up an OEM USB chooser / system overlay that only pauses the activity.
        super.onPause();
    }

    @Override protected void onStop() {
        foreground = false;
        Session target = session;
        if (target != null) {
            if (awaitingAuthentication) handler.postDelayed(expireBackground, AUTH_BACKGROUND_TIMEOUT_MS);
            else if (target.starting) handler.postDelayed(expireBackground,
                    Math.max(1, ROOT_START_TIMEOUT_MS - (now() - target.startedAt)));
            else handler.postDelayed(expireBackground, TRANSIENT_BACKGROUND_TIMEOUT_MS);
        }
        super.onStop();
    }

    @Override protected void onDestroy() {
        alive = false;
        stopSession(R.string.usb_emulation_stopped);
        handler.removeCallbacksAndMessages(null);
        if (application != null) application.unlisten(this);
        startupWorker.shutdownNow();
        super.onDestroy();
    }

    @Override public void onBackPressed() {
        stopSession(R.string.usb_emulation_stopped);
        VaultUi.backToHome(this);
    }

    @Override public void onUserInteraction() {
        super.onUserInteraction();
        if (application != null) application.userActivity();
    }

    private void startSession() {
        if (!alive || !foreground || session != null) return;
        application.checkExpiry();
        if (!application.vaultOpen()) { application.requestAppAccess(this); return; }
        KeyguardManager manager = (KeyguardManager) getSystemService(KEYGUARD_SERVICE);
        if (manager == null || !manager.isDeviceSecure()) { setStatus(R.string.passkey_device_lock); return; }
        final long appGen = application.sessionGeneration();
        final long vaultGen = VaultSession.generation();
        final AtomicReference<Session> sessionHolder = new AtomicReference<>();
        YubiOtpEmulator.SlotProvider otpProvider = new YubiOtpEmulator.SlotProvider() {
            @Override public boolean isConfigured(int slot) {
                Session current = sessionHolder.get();
                if (!sessionValid(current) || current.vaultGeneration != VaultSession.generation()) return false;
                return findHmacProfileForSlot(slot) != null;
            }
            @Override public byte[] computeHmac(int slot, byte[] challenge) throws IOException {
                Session current = sessionHolder.get();
                if (!sessionValid(current) || current.vaultGeneration != VaultSession.generation()) return null;
                String profileId = findHmacProfileForSlot(slot);
                if (profileId == null) return null;
                byte[] response = SavedKeyResponder.respond(profileId, challenge, current.vaultGeneration);
                handler.post(() -> {
                    if (sessionValid(current)) {
                        current.completedOperation = true;
                        setStatus(R.string.usb_emulation_otp_answered);
                    }
                });
                return response;
            }
        };
        final Session target = new Session(appGen, vaultGen, vault, application.hardwareCredentials(), otpProvider);
        sessionHolder.set(target);
        target.transport = new CtapHidTransport(new CtapHidTransport.Listener() {
            @Override public void onReport(byte[] report) throws IOException {
                try {
                    if (target.closed || session != target || target.gadget == null)
                        throw new IOException("USB session closed");
                    target.gadget.writeReport(report);
                } finally { Arrays.fill(report, (byte) 0); }
            }
            @Override public void onRequest(CtapHidTransport.Transaction transaction, byte[] command) {
                if (target.hostDetected.compareAndSet(false, true)) handler.post(() -> {
                    if (sessionValid(target) && !target.completedOperation)
                        setStatus(R.string.usb_emulation_host_detected);
                });
                PendingRequest request = new PendingRequest(target, transaction, command);
                PendingRequest previous = target.request.getAndSet(request);
                if (previous != null) previous.invalidate();
                request.trackWork(vaultWorker.submit(() -> inspectRequest(request)));
            }
            @Override public void onCancelled(CtapHidTransport.Transaction transaction) {
                PendingRequest request = target.request.get();
                if (request != null && request.transaction == transaction
                        && target.request.compareAndSet(request, null)) {
                    request.invalidate();
                    handler.post(() -> clearCancelledRequestUi(request));
                }
            }
            @Override public void onSessionReset() {
                PendingRequest request = target.request.getAndSet(null);
                if (request != null) {
                    request.invalidate();
                    handler.post(() -> clearCancelledRequestUi(request));
                }
                // This callback holds the transport monitor: never take the authenticator monitor here.
                vaultWorker.execute(target.authenticator::cancel);
            }
        });
        target.gadget = new RootUsbGadget(getApplicationContext(), new RootUsbGadget.Listener() {
            @Override public void onReady() {
                target.ready = true;
                handler.post(() -> {
                    if (!sessionValid(target)) { target.gadget.close(); return; }
                    target.starting = false;
                    handler.removeCallbacks(expireStartup);
                    handler.postDelayed(expireSession, SESSION_TIMEOUT_MS);
                    setStatus(target.gadget != null && target.gadget.isOtpActive()
                            ? R.string.usb_emulation_ready_yubikey : R.string.usb_emulation_ready);
                    render();
                });
            }
            @Override public void onReport(byte[] report) {
                try {
                    if (sessionValid(target)) target.transport.receive(report, now());
                } catch (IOException | RuntimeException error) {
                    invalidateSession(target);
                    target.gadget.close();
                    handler.post(() -> { if (session == target) stopSession(R.string.usb_emulation_connection_failed); });
                } finally { Arrays.fill(report, (byte) 0); }
            }
            @Override public void onOtpSetReport(byte[] report) {
                try {
                    if (sessionValid(target)) target.otpEmulator.setFeatureReport(report);
                } finally { Arrays.fill(report, (byte) 0); }
            }
            @Override public byte[] onOtpGetReport() {
                if (!sessionValid(target)) return new byte[YubiOtpEmulator.FEATURE_REPORT_SIZE];
                return target.otpEmulator.getFeatureReport();
            }
            @Override public void onClosed(String message) {
                invalidateSession(target);
                handler.post(() -> {
                    boolean restoreFailed = RootUsbGadget.RESTORE_FAILURE_MESSAGE.equals(message);
                    if (session == target) {
                        stopSessionWithText(restoreFailed ? getString(R.string.usb_emulation_restore_failed)
                                : (message != null && !message.isEmpty() ? message
                                : getString(target.ready ? R.string.usb_emulation_connection_failed
                                : R.string.usb_emulation_start_failed)));
                    } else if (alive && session == null && restoringSession == target && restoreFailed) {
                        // Stop clears the active session before the helper finishes restoring USB.
                        setStatus(R.string.usb_emulation_restore_failed);
                    }
                    if (restoringSession == target) restoringSession = null;
                });
            }
        });
        session = target;
        restoringSession = null;
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        setStatus(R.string.usb_emulation_starting);
        render();
        handler.post(tick);
        handler.postDelayed(expireStartup, ROOT_START_TIMEOUT_MS);
        startupWorker.execute(() -> {
            try {
                if (sessionValid(target)) target.gadget.start();
                else target.gadget.close();
            } catch (Exception error) {
                invalidateSession(target);
                target.gadget.close();
                handler.post(() -> { if (session == target) stopSession(R.string.usb_emulation_start_failed); });
            }
        });
    }

    private void inspectRequest(PendingRequest request) {
        byte[] command = null;
        try {
            if (!requestValid(request)) return;
            command = request.copyCommand();
            if (command == null) return;
            CtapAuthenticator.RequestInfo info = request.session.authenticator.inspect(command);
            if (!requestValid(request)) return;
            if (info.getCommandCode() == 2 && !info.requiresUserPresence()) {
                request.silentPreflight = true;
                runCommand(request, null);
            } else if (info.getCommandCode() == 4 || info.getCommandCode() == 8) runCommand(request, null);
            else handler.post(() -> showConsent(request, info));
        } catch (IOException | RuntimeException error) {
            runCommand(request, null);
        } finally { if (command != null) Arrays.fill(command, (byte) 0); }
    }

    private void showConsent(PendingRequest request, CtapAuthenticator.RequestInfo info) {
        if (!requestValid(request)) return;
        if (!foreground) { submitCommand(request, null); return; }
        request.session.completedOperation = false;
        try {
            request.session.transport.keepAlive(request.transaction, CtapHidTransport.STATUS_UPNEEDED, now());
        } catch (IOException error) { stopSession(R.string.usb_emulation_connection_failed); return; }
        String account = info.getUserName().isEmpty() ? getString(R.string.passkey_account_chooser) : info.getUserName();
        consentRequest = request;
        consent = new AlertDialog.Builder(this).setTitle(R.string.passkey_confirm_title)
                .setMessage(getString(R.string.passkey_confirm, info.getOperation(), info.getRpId(), account))
                .setNegativeButton(android.R.string.cancel, (dialog, which) -> submitCommand(request, null))
                .setPositiveButton(android.R.string.ok, (dialog, which) -> authenticateRequest(request, info.getRpId()))
                .create();
        if (consent.getWindow() != null) consent.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        consent.setOnCancelListener(dialog -> submitCommand(request, null));
        consent.show();
        setStatus(R.string.usb_emulation_waiting_approval);
    }

    @SuppressWarnings("deprecation")
    private void authenticateRequest(PendingRequest request, String rpId) {
        if (!foreground || !requestValid(request)) { submitCommand(request, null); return; }
        KeyguardManager manager = (KeyguardManager) getSystemService(KEYGUARD_SERVICE);
        Intent confirmation = manager == null ? null
                : manager.createConfirmDeviceCredentialIntent(getString(R.string.passkey_device_auth), rpId);
        if (confirmation == null) { submitCommand(request, null); setStatus(R.string.passkey_device_lock); return; }
        authenticationRequest = request;
        awaitingAuthentication = true;
        try { startActivityForResult(confirmation, AUTH); }
        catch (RuntimeException error) {
            authenticationRequest = null;
            awaitingAuthentication = false;
            submitCommand(request, null);
        }
    }

    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode != AUTH) return;
        PendingRequest request = authenticationRequest;
        boolean expectedConfirmation = awaitingAuthentication;
        authenticationRequest = null;
        awaitingAuthentication = false;
        handler.removeCallbacks(expireBackground);
        if (request == null || !requestValid(request)) return;
        CtapAuthenticator.Approval approval = null;
        byte[] command = null;
        try {
            if (expectedConfirmation && resultCode == RESULT_OK) {
                command = request.copyCommand();
                if (command != null && requestValid(request)) {
                    approval = CtapAuthenticator.Approval.afterSystemDeviceAuthentication(command);
                    request.systemApproved = true;
                }
            }
        } finally { if (command != null) Arrays.fill(command, (byte) 0); }
        submitCommand(request, approval);
    }

    private void submitCommand(PendingRequest request, CtapAuthenticator.Approval approval) {
        clearRequestUi(request);
        if (!requestValid(request)) return;
        try {
            request.session.transport.keepAlive(request.transaction, CtapHidTransport.STATUS_PROCESSING, now());
        } catch (IOException error) { stopSession(R.string.usb_emulation_connection_failed); return; }
        request.trackWork(vaultWorker.submit(() -> runCommand(request, approval)));
    }

    private void runCommand(PendingRequest request, CtapAuthenticator.Approval approval) {
        byte[] command = null;
        byte[] response = null;
        try {
            if (!requestValid(request)) return;
            command = request.copyCommand();
            if (command == null) return;
            synchronized (vault) {
                if (!requestValid(request)) return;
                // A positive approval can only run after this request's fresh system confirmation.
                if (approval != null && !request.systemApproved) return;
                response = request.session.authenticator.handle(command, approval);
            }
            if (!request.publishResponse(response)) return;
            response = null;
            handler.post(() -> completeRequest(request));
        } finally {
            if (command != null) Arrays.fill(command, (byte) 0);
            if (response != null) Arrays.fill(response, (byte) 0);
        }
    }

    private void completeRequest(PendingRequest request) {
        byte[] response = request.takeResponse();
        if (response == null) return;
        try {
            if (!requestValid(request)) return;
            boolean sent = request.session.transport.complete(request.transaction, response, now());
            request.session.request.compareAndSet(request, null);
            request.completed();
            clearRequestUi(request);
            if (!sent) return;
            if (request.silentPreflight) {
                // Windows uses this response only to discover whether an allow-list ID exists.
                // Preserve the visible state until its normal up=true request arrives.
            } else if (response[0] == 0) {
                if (request.commandCode == 1) {
                    request.session.completedOperation = true;
                    setStatus(R.string.usb_emulation_created);
                } else if (request.commandCode == 2 || request.commandCode == 8) {
                    request.session.completedOperation = true;
                    setStatus(R.string.usb_emulation_signed_in);
                }
                // Discovery requests must not erase a completed operation's status.
            } else if (request.commandCode == 1 || request.commandCode == 2 || !request.session.completedOperation)
                status.setText(getString(R.string.passkey_request_rejected, response[0] & 255));
        } catch (IOException | RuntimeException error) { stopSession(R.string.usb_emulation_connection_failed); }
        finally { Arrays.fill(response, (byte) 0); }
    }

    private boolean sessionValid(Session target) {
        return alive && target != null && !target.closed && session == target
                && application.vaultOpen() && target.appGeneration == application.sessionGeneration();
    }

    private boolean requestValid(PendingRequest request) {
        if (request == null || request.invalid || !sessionValid(request.session)
                || request.session.request.get() != request) return false;
        try { return request.session.transport.isActive(request.transaction, now()); }
        catch (IOException error) {
            invalidateSession(request.session);
            handler.post(() -> { if (session == request.session) stopSession(R.string.usb_emulation_connection_failed); });
            return false;
        }
    }

    private void clearRequestUi(PendingRequest request) {
        if (consentRequest == request) {
            if (consent != null) consent.dismiss();
            consent = null;
            consentRequest = null;
        }
        if (authenticationRequest == request) {
            authenticationRequest = null;
            awaitingAuthentication = false;
            handler.removeCallbacks(expireBackground);
            try { finishActivity(AUTH); } catch (RuntimeException ignored) { }
        }
    }

    private void clearCancelledRequestUi(PendingRequest request) {
        clearRequestUi(request);
        if (session == request.session && !foreground && !request.session.starting)
            stopSession(R.string.usb_emulation_background_stopped);
    }

    private static void invalidateSession(Session target) {
        if (target == null) return;
        target.closed = true;
        PendingRequest request = target.request.getAndSet(null);
        if (request != null) request.invalidate();
    }

    private void stopSession(int message) {
        stopSessionWithText(alive ? getString(message) : null);
    }

    private void stopSessionWithText(String message) {
        Session target = session;
        session = null;
        handler.removeCallbacks(tick);
        handler.removeCallbacks(expireStartup);
        handler.removeCallbacks(expireSession);
        handler.removeCallbacks(expireBackground);
        if (consentRequest != null) clearRequestUi(consentRequest);
        if (authenticationRequest != null) clearRequestUi(authenticationRequest);
        if (target != null) {
            restoringSession = target;
            invalidateSession(target);
            target.transport.close();
            target.otpEmulator.reset();
            if (target.gadget != null) target.gadget.close();
            vaultWorker.execute(target.authenticator::cancel);
        }
        getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        if (alive) {
            if (message != null && status != null) status.setText(message);
            render();
        }
    }

    private static String findHmacProfileForSlot(int slot) {
        if (!VaultSession.isUnlocked()) return null;
        List<HmacProfile> profiles = VaultSession.profiles();
        for (HmacProfile profile : profiles) {
            if (profile.getSlot() == slot) return profile.getId();
        }
        return null;
    }

    @Override public void onVaultLocked() {
        Session target = session;
        invalidateSession(target);
        if (target != null && target.gadget != null) target.gadget.close();
        handler.post(() -> { if (alive) stopSession(R.string.usb_emulation_locked); });
    }

    private void render() {
        if (start == null || !alive) return;
        Session target = session;
        start.setEnabled(target == null && application.vaultOpen());
        start.setVisibility(target == null ? View.VISIBLE : View.GONE);
        stop.setVisibility(target == null ? View.GONE : View.VISIBLE);
        progress.setVisibility(target != null && target.starting ? View.VISIBLE : View.GONE);
    }

    private void setStatus(int message) { if (alive && status != null) status.setText(message); }
    private static long now() { return SystemClock.elapsedRealtime(); }
}
