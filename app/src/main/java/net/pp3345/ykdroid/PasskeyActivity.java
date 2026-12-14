package net.pp3345.ykdroid;

import android.Manifest;
import android.annotation.TargetApi;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.KeyguardManager;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.text.InputType;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.TextView;

import net.pp3345.ykdroid.fido.CtapAuthenticator;
import net.pp3345.ykdroid.fido.PasskeyVault;
import net.pp3345.ykdroid.fido.hybrid.HybridBluetooth;
import net.pp3345.ykdroid.fido.hybrid.HybridSession;
import net.pp3345.ykdroid.fido.hybrid.QRHybridPayload;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Arrays;
import java.util.Locale;
import java.util.List;
import java.util.concurrent.ExecutorService;

/** Standalone QR authenticator for Android 13; does not call Android 14 provider APIs. */
@TargetApi(33)
public final class PasskeyActivity extends Activity implements YkDroidApplication.LockListener {
    private static final int SCAN = 20, AUTH = 21, EXPORT = 22, IMPORT = 23, BLUETOOTH = 24;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private ExecutorService worker;
    private YkDroidApplication application;
    private PasskeyVault vault;
    private CtapAuthenticator authenticator;
    private HybridBluetooth bluetooth;
    private volatile HybridSession session;
    private TextView status;
    private TextView outcome;
    private Button connectionDetails;
    private LinearLayout accounts;
    private Button unlock, enroll, scan, stop;
    private ProgressBar progress;
    private EditText search;
    private PasskeyListLoader listLoader;
    private AlertDialog form;
    private volatile boolean alive = true;
    private volatile boolean foreground;
    private boolean external, awaitingAuth, busy;
    private volatile long generation;
    private long connectionId;
    private byte[] pendingCommand;
    private long pendingConnection;
    private byte[] pendingExport;
    private String pendingQr;
    private String pendingAction;
    private boolean actionUnlockRequested;
    private final Runnable expireConnection = () -> { stopConnection(); setStatus(getString(R.string.passkey_timeout)); };
    private final Runnable expireBackground = () -> { stopConnection(); setStatus(getString(R.string.passkey_timeout)); };

    private interface Work { void run() throws Exception; }

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        if (Build.VERSION.SDK_INT < 33) {
            TextView message = new TextView(this); message.setText(R.string.passkey_android13); setContentView(message); return;
        }
        application = VaultUi.app(this);
        pendingAction=getIntent().getStringExtra(VaultUi.ACTION); getIntent().removeExtra(VaultUi.ACTION);
        worker = application.vaultWorker();
        vault = application.passkeys();
        listLoader = new PasskeyListLoader(vault,worker,this::runOnUiThread);
        application.listen(this);
        authenticator = new CtapAuthenticator(vault, application.hardwareCredentials(),
                java.util.Collections.singletonList("hybrid"));
        bluetooth = new HybridBluetooth(this, message -> {
            final HybridSession failed = session;
            runOnUiThread(() -> {
                if (!alive || failed == null || session != failed) return;
                stopConnection(); setStatus(message);
            });
        });
        View content = getLayoutInflater().inflate(R.layout.activity_passkey_vault, new LinearLayout(this), false);
        VaultUi.attach(this, content, getString(R.string.nav_passkeys), -1, this::showMenu);
        status = findViewById(R.id.passkeyStatus);
        outcome = findViewById(R.id.passkeyOutcome);
        connectionDetails = findViewById(R.id.passkeyConnectionDetails);
        connectionDetails.setOnClickListener(view -> status.setVisibility(status.getVisibility() == View.VISIBLE ? View.GONE : View.VISIBLE));
        enroll = findViewById(R.id.passkeyEnroll);
        unlock = findViewById(R.id.passkeyUnlock);
        scan = findViewById(R.id.passkeyScan);
        stop = findViewById(R.id.passkeyStop);
        progress = findViewById(R.id.passkeyProgress);
        search = findViewById(R.id.passkeySearch);
        accounts = findViewById(R.id.passkeyAccounts);
        enroll.setText(R.string.shared_setup_button);
        enroll.setOnClickListener(view -> openSharedVault());
        unlock.setOnClickListener(view -> openSharedVault());
        scan.setOnClickListener(view -> {
            if (outcome.getVisibility() == View.VISIBLE) { stopConnection(); clearOutcome(); }
            showConnectionGuide(false);
        });
        stop.setOnClickListener(view -> { stopConnection(); render(); });
        VaultUi.search(search, this::render);
        render();
    }

    @Override protected void onResume() {
        super.onResume(); foreground = true; handler.removeCallbacks(expireBackground);
        if (vault != null && !busy) render();
        drainPendingQr();
        handler.post(this::runPendingAction);
    }

    private void runPendingAction() {
        if(pendingAction==null || !alive || !foreground || vault==null || busy || session!=null) return;
        if(!sessionOpen()) {
            if(actionUnlockRequested) { pendingAction=null; actionUnlockRequested=false; return; }
            actionUnlockRequested=true; openSharedVault(); return;
        }
        String action=pendingAction; pendingAction=null; actionUnlockRequested=false;
        if(VaultUi.EXPORT.equals(action)) exportSharedBackup();
        else if(VaultUi.IMPORT.equals(action)) chooseImport();
        else if(VaultUi.SCAN.equals(action)) openScanner();
        else if(VaultUi.CONNECT.equals(action) || VaultUi.CREATE.equals(action)) showConnectionGuide(VaultUi.CREATE.equals(action));
    }

    private void openScanner() {
        if(!sessionOpen() || busy || session!=null) return;
        external=true; startActivityForResult(new Intent(this,PasskeyQrActivity.class),SCAN);
    }

    private void showConnectionGuide(boolean creating) {
        if(!sessionOpen() || busy || session!=null) return;
        form=new AlertDialog.Builder(this).setTitle(creating?R.string.add_website_key:R.string.home_computer_title)
                .setMessage(creating?R.string.passkey_create_steps:R.string.passkey_connect_steps)
                .setNegativeButton(android.R.string.cancel,null)
                .setPositiveButton(R.string.scan_computer_code,(dialog,which)->{
                    openScanner();
                }).create();
        secure(form); form.show();
    }

    @Override protected void onStop() {
        foreground = false;
        if (form != null) { form.dismiss(); form = null; }
        if (vault != null) {
            listLoader.cancel(); accounts.removeAllViews();
            if (external) handler.postDelayed(expireBackground, awaitingAuth ? 60000 : 30000);
            else stopConnection();
        }
        super.onStop();
    }

    @Override protected void onDestroy() {
        alive = false; handler.removeCallbacksAndMessages(null);
        generation++;
        if (vault != null) {
            listLoader.cancel(); application.unlisten(this); stopConnection();
        }
        if (pendingExport != null) Arrays.fill(pendingExport, (byte) 0);
        pendingExport = null; pendingQr = null; super.onDestroy();
    }

    private void render() {
        if (vault == null || status == null) return;
        boolean open = sessionOpen(), connected = session != null;
        boolean sharedExists = application.hasSharedVault();
        enroll.setVisibility(sharedExists ? View.GONE : View.VISIBLE);
        unlock.setVisibility(sharedExists && !open ? View.VISIBLE : View.GONE);
        scan.setVisibility(open ? View.VISIBLE : View.GONE);
        search.setVisibility(open ? View.VISIBLE : View.GONE);
        progress.setVisibility(busy ? View.VISIBLE : View.GONE);
        stop.setVisibility(connected ? View.VISIBLE : View.GONE);
        if (!connected) status.setText(open ? getString(R.string.vault_open_status, VaultUi.timeoutLabel(this))
                : getString(sharedExists ? R.string.shared_locked_help : R.string.shared_password_help));
        boolean completed = outcome.getVisibility() == View.VISIBLE;
        scan.setText(completed ? R.string.passkey_scan_next : R.string.scan_qr_short);
        boolean enabled = !busy && (!connected || completed);
        enroll.setEnabled(enabled); unlock.setEnabled(enabled); scan.setEnabled(enabled && deviceSecure());
        accounts.removeAllViews();
        listLoader.cancel();
        if (!open || busy || !alive || !foreground) return;
        progress.setVisibility(View.VISIBLE);
        final long expected=application.sessionGeneration();
        final String query=search.getText().toString().trim().toLowerCase(Locale.ROOT);
        listLoader.load(new PasskeyListLoader.Listener() {
            private boolean current() { return alive && !busy && sessionOpen() && expected==application.sessionGeneration(); }
            @Override public void loaded(List<PasskeyListLoader.Row> rows) {
                if(!current()) return;
                progress.setVisibility(View.GONE); renderAccounts(rows,query);
            }
            @Override public void failed() {
                if(!current()) return;
                progress.setVisibility(View.GONE); status.setText(R.string.passkey_password_failed);
            }
        });
        if (!deviceSecure() && !connected) status.setText(R.string.passkey_device_lock);
    }

    private void renderAccounts(List<PasskeyListLoader.Row> rows,String query) {
        accounts.removeAllViews();
        for(PasskeyListLoader.Row row:rows) {
            if(!(row.website+" "+row.account).toLowerCase(Locale.ROOT).contains(query)) continue;
            LinearLayout card=VaultUi.column(this);
            card.setPadding(dp(18),dp(18),dp(18),dp(18)); card.setBackgroundResource(R.drawable.profile_card);
            TextView website=VaultUi.text(this,row.website,18);
            website.setTypeface(null,android.graphics.Typeface.BOLD); card.addView(website);
            TextView account=VaultUi.text(this,row.account,14); account.setPadding(0,dp(4),0,0); card.addView(account);
            TextView dates=VaultUi.text(this,PasskeyDates.describe(this,row.createdAt,row.lastUsedAt),13); dates.setPadding(0,dp(8),0,0); card.addView(dates);
            LinearLayout.LayoutParams params=new LinearLayout.LayoutParams(-1,-2); params.bottomMargin=dp(12); accounts.addView(card,params);
        }
        if(accounts.getChildCount()==0) {
            TextView message=VaultUi.text(this,getString(rows.isEmpty()?R.string.passkeys_empty_title:R.string.vault_no_matches),20);
            message.setPadding(dp(12),dp(32),dp(12),dp(12)); accounts.addView(message);
            if(rows.isEmpty()) accounts.addView(VaultUi.text(this,getString(R.string.passkeys_empty_help),15));
        }
    }

    private boolean sessionOpen() { return application != null && application.passkeysOpen(); }
    private void openSharedVault() { if (!busy && session == null) application.requestAppAccess(this); }
    @Override public void onUserInteraction() { super.onUserInteraction(); if (application != null) application.userActivity(); }
    private void showMenu() {
        if (busy || session != null) return;
        String[] items = {getString(R.string.vault_backups),getString(R.string.vault_timeout_title),getString(R.string.lock_backups),getString(R.string.vault_advanced)};
        new AlertDialog.Builder(this).setTitle(R.string.vault_menu).setItems(items,(dialog,index)->{
            if(index==0) showBackups();
            else if(index==1) VaultUi.chooseTimeout(this,this::render);
            else if(index==2) lockVault();
            else if(session==null) new AlertDialog.Builder(this).setTitle(R.string.vault_advanced)
                .setItems(new String[]{getString(R.string.passkey_paste),getString(R.string.passkey_relay)},(d,action)->{
                    if(action==0) {
                        if(sessionOpen()) promptQr(); else showUnlockHelp();
                    } else promptRelay();
                }).show();
        }).show();
    }
    private void showBackups() {
        if (!sessionOpen()) { showUnlockHelp(); return; }
        if (session != null) return;
        new AlertDialog.Builder(this).setTitle(R.string.vault_backups)
            .setItems(new String[]{getString(R.string.export_backup),getString(R.string.import_backup)},(dialog,index)->{
                if(index==0) exportSharedBackup(); else chooseImport();
            }).show();
    }
    private void showUnlockHelp() {
        new AlertDialog.Builder(this).setMessage(R.string.passkey_unlock_for_actions)
            .setPositiveButton(android.R.string.ok,null).show();
    }

    private boolean deviceSecure() {
        KeyguardManager manager = (KeyguardManager) getSystemService(KEYGUARD_SERVICE);
        return manager != null && manager.isDeviceSecure();
    }

    private void exportSharedBackup() {
        if (!sessionOpen() || busy || session != null) return;
        final long expected = generation;
        background(() -> {
            char[] master = application.sharedVault().password();
            try {
                if (!alive || expected != generation || !sessionOpen()) throw new IOException("Vault session expired");
                pendingExport = vault.exportBackup(master);
            } finally { Arrays.fill(master, '\0'); }
        }, this::chooseExport);
    }

    private void promptImportPassword(Uri uri) {
        if (busy || session != null || !sessionOpen()) return;
        final long expected = generation;
        final EditText password = passwordField(R.string.backup_password);
        AlertDialog dialog = new AlertDialog.Builder(this).setTitle(R.string.import_backup)
                .setMessage(R.string.passkey_import_password_help).setView(password)
                .setNegativeButton(android.R.string.cancel, null).setPositiveButton(R.string.import_backup, null).create();
        secure(dialog); form = dialog;
        dialog.setOnShowListener(ignored -> dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(view -> {
            final char[] secret = readPassword(password);
            if (secret.length == 0 || secret.length > 1024) { Arrays.fill(secret, '\0'); password.setError(getString(R.string.password_required)); return; }
            password.getText().clear(); dialog.dismiss();
            background(() -> {
                byte[] decoded = null;
                try {
                    decoded = readDocument(uri);
                    synchronized (vault) {
                        if (!alive || expected != generation || !sessionOpen()) throw new IOException("Vault session expired");
                        vault.importBackup(decoded, secret);
                    }
                } finally { Arrays.fill(secret, '\0'); if (decoded != null) Arrays.fill(decoded, (byte)0); }
            }, () -> setStatus(getString(R.string.passkey_imported)));
        }));
        dialog.setOnDismissListener(ignored -> password.getText().clear()); dialog.show();
    }
    private void promptQr() {
        final EditText input = new EditText(this); input.setHint("FIDO:/…"); input.setSaveEnabled(false); input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        input.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        AlertDialog dialog = new AlertDialog.Builder(this).setTitle(R.string.passkey_paste).setView(input)
                .setNegativeButton(android.R.string.cancel, null).setPositiveButton(android.R.string.ok, null).create();
        secure(dialog); form = dialog;
        dialog.setOnShowListener(ignored -> dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(view -> {
            String qr = input.getText().toString().trim(); input.getText().clear(); dialog.dismiss(); startConnection(qr);
        }));
        dialog.setOnDismissListener(ignored -> input.getText().clear()); dialog.show();
    }

    private void startConnection(String qr) {
        if (!alive) return;
        if (busy) { pendingQr = qr; return; }
        if (!foreground) { pendingQr = qr; return; }
        if (!sessionOpen()) { render(); return; }
        if (!deviceSecure()) { setStatus(getString(R.string.passkey_device_lock)); return; }
        if (qr == null || qr.length() > 8192) { setStatus(getString(R.string.passkey_qr_invalid)); return; }
        if (checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT) != PackageManager.PERMISSION_GRANTED ||
                checkSelfPermission(Manifest.permission.BLUETOOTH_ADVERTISE) != PackageManager.PERMISSION_GRANTED) {
            pendingQr = qr;
            requestPermissions(new String[]{Manifest.permission.BLUETOOTH_CONNECT, Manifest.permission.BLUETOOTH_ADVERTISE}, BLUETOOTH); return;
        }
        clearOutcome();
        stopConnection();
        QRHybridPayload payload = null;
        try {
            payload = QRHybridPayload.parse(qr);
            Long created = payload.getCreationTimeEpochSeconds();
            if (created != null && Math.abs(System.currentTimeMillis()/1000 - created) > 600) throw new IOException("Stale QR");
            final long id = ++connectionId;
            int relayId = getPreferences(MODE_PRIVATE).getInt("relayId", 0);
            session = new HybridSession(payload, relayId, authenticator.getInfo(), new HybridSession.Listener() {
                @Override public void onStatus(String message) { runOnUiThread(() -> { if (alive && id == connectionId && session != null) setStatus(message); }); }
                @Override public void onAdvert(byte[] data) { runOnUiThread(() -> {
                    try { if (alive && id == connectionId && session != null) bluetooth.start(data); }
                    catch (Exception error) { stopConnection(); setStatus(error.getMessage()); }
                    finally { Arrays.fill(data, (byte) 0); }
                }); }
                @Override public void onRequest(byte[] command) { runOnUiThread(() -> {
                    if (alive && id == connectionId && session != null && foreground) showRequest(command);
                    else Arrays.fill(command, (byte) 0);
                }); }
                @Override public void onClosed(String message) { runOnUiThread(() -> { if (alive && id == connectionId) { stopConnection(); setStatus(message); } }); }
            });
            session.start();
            handler.postDelayed(expireConnection, 180000);
            getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
            render();
        } catch (Exception error) {
            if (payload != null) payload.close(); stopConnection(); setStatus(getString(R.string.passkey_qr_invalid));
        }
    }

    private void showRequest(byte[] command) {
        // Protocol numbers only: never log request bytes, RP/account text, or QR material.
        if (BuildConfig.DEBUG) android.util.Log.d("ykDroidProtocol", "Received CTAP command=" + (command.length == 0 ? -1 : command[0] & 255) + " length=" + command.length);
        try {
            CtapAuthenticator.RequestInfo info = authenticator.inspect(command);
            boolean userOperation = info.getCommandCode() == 1 ||
                    (info.getCommandCode() == 2 && info.requiresUserPresence());
            if (userOperation) clearOutcome();
            if (!userOperation) { processCommand(command, null, false); return; }
            pendingCommand = command; pendingConnection = connectionId;
            String account = info.getUserName().isEmpty() ? getString(R.string.passkey_account_chooser) : info.getUserName();
            AlertDialog dialog = new AlertDialog.Builder(this).setTitle(R.string.passkey_confirm_title)
                    .setMessage(getString(R.string.passkey_confirm, info.getOperation(), info.getRpId(), account))
                    .setNegativeButton(android.R.string.cancel, (ignored, button) -> rejectRequest())
                    .setPositiveButton(android.R.string.ok, (ignored, button) -> authenticateRequest(info.getRpId())).create();
            secure(dialog); form = dialog; dialog.setOnCancelListener(ignored -> rejectRequest()); dialog.show();
        } catch (IOException error) { processCommand(command, null, false); }
    }

    private void authenticateRequest(String rpId) {
        if (pendingCommand == null || session == null || pendingConnection != connectionId || !sessionOpen()) { rejectRequest(); return; }
        KeyguardManager manager = (KeyguardManager) getSystemService(KEYGUARD_SERVICE);
        Intent intent = manager == null ? null : manager.createConfirmDeviceCredentialIntent(getString(R.string.passkey_device_auth), rpId);
        if (intent == null) { rejectRequest(); setStatus(getString(R.string.passkey_device_lock)); return; }
        awaitingAuth = true; external = true;
        try { startActivityForResult(intent, AUTH); }
        catch (RuntimeException error) { awaitingAuth = false; external = false; rejectRequest(); }
    }

    private void rejectRequest() {
        awaitingAuth = false;
        byte[] request = pendingCommand; pendingCommand = null;
        if (request != null) processCommand(request, null, true);
    }

    private void processCommand(byte[] command, CtapAuthenticator.Approval approval, boolean userOperation) {
        final HybridSession target = session;
        final long expected = generation;
        final int commandCode = command.length == 0 ? -1 : command[0] & 255;
        if (target == null || !target.isOpen()) { Arrays.fill(command, (byte) 0); return; }
        worker.execute(() -> {
            byte[] response = null;
            try {
                synchronized (vault) {
                    if (!alive || generation != expected || session != target || !sessionOpen()) return;
                    response = authenticator.handle(command, approval);
                    if (BuildConfig.DEBUG) android.util.Log.d("ykDroidProtocol", "CTAP command=" + (command.length == 0 ? -1 : command[0] & 255) + " status=" + (response[0] & 255));
                }
                final byte[] result = response; response = null;
                runOnUiThread(() -> {
                    try {
                        if (alive && session == target && target.isOpen() && sessionOpen()) {
                            target.respond(result);
                            // A later control request or disconnect must not erase a completed operation.
                            // Only claim a response was sent: acceptance is confirmed by the computer.
                            if (userOperation && result[0] == 0 && (commandCode == 1 || commandCode == 2)) {
                                outcome.setText(commandCode == 1 ? R.string.passkey_created_response_sent : R.string.passkey_assertion_response_sent);
                                outcome.setVisibility(View.VISIBLE);
                                connectionDetails.setVisibility(View.VISIBLE);
                                status.setVisibility(View.GONE);
                            }
                            render();
                            if (userOperation) setStatus(result[0] == 0 ? getString(R.string.passkey_success)
                                    : getString(R.string.passkey_request_rejected, result[0] & 255));
                        }
                    } catch (Exception error) { stopConnection(); setStatus(getString(R.string.passkey_transport_failed)); }
                    finally { Arrays.fill(result, (byte) 0); }
                });
            } finally { Arrays.fill(command, (byte) 0); if (response != null) Arrays.fill(response, (byte) 0); }
        });
    }

    private void chooseExport() {
        if (pendingExport == null) return;
        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT).setType("application/octet-stream").addCategory(Intent.CATEGORY_OPENABLE)
                .putExtra(Intent.EXTRA_TITLE, "ykdroid-passkeys.ykp");
        external = true; startActivityForResult(intent, EXPORT);
    }

    private void chooseImport() {
        if (!sessionOpen() || busy || session != null) return;
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE);
        external = true; startActivityForResult(intent, IMPORT);
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        external = false; handler.removeCallbacks(expireBackground);
        if (request == AUTH) {
            boolean wasAwaitingAuth = awaitingAuth;
            awaitingAuth = false;
            byte[] command = pendingCommand; pendingCommand = null;
            if (command == null) return;
            CtapAuthenticator.Approval approval = wasAwaitingAuth && result == RESULT_OK && pendingConnection == connectionId && sessionOpen() && session != null && session.isOpen()
                    ? CtapAuthenticator.Approval.afterSystemDeviceAuthentication(command) : null;
            processCommand(command, approval, true); return;
        }
        if (request == SCAN && result == RESULT_OK && data != null) { startConnection(data.getStringExtra(PasskeyQrActivity.RESULT_QR)); return; }
        Uri uri = result == RESULT_OK && data != null ? data.getData() : null;
        if (request == EXPORT) {
            final byte[] encrypted = pendingExport; pendingExport = null;
            if (encrypted == null) return;
            if (!contentUri(uri)) { Arrays.fill(encrypted, (byte) 0); return; }
            background(() -> {
                try (OutputStream stream = getContentResolver().openOutputStream(uri, "wt")) {
                    if (stream == null) throw new IOException("Could not open destination"); stream.write(encrypted); stream.flush();
                } finally { Arrays.fill(encrypted, (byte) 0); }
                synchronized (vault) { if (sessionOpen()) vault.markBackupExported(); }
            }, () -> setStatus(getString(R.string.passkey_backup_saved)));
        } else if (request == IMPORT && contentUri(uri)) {
            if (!sessionOpen()) setStatus(getString(R.string.passkey_locked)); else promptImportPassword(uri);
        }
    }

    @Override public void onRequestPermissionsResult(int request, String[] permissions, int[] grants) {
        super.onRequestPermissionsResult(request, permissions, grants);
        if (request == BLUETOOTH) {
            String qr = pendingQr; pendingQr = null;
            if (grants.length == 2 && grants[0] == PackageManager.PERMISSION_GRANTED && grants[1] == PackageManager.PERMISSION_GRANTED && qr != null) startConnection(qr);
            else setStatus(getString(R.string.passkey_permission));
        }
    }

    private void promptRelay() {
        EditText input = new EditText(this); input.setHint(R.string.passkey_relay_id); input.setInputType(InputType.TYPE_CLASS_NUMBER);
        input.setText(String.valueOf(getPreferences(MODE_PRIVATE).getInt("relayId", 0)));
        AlertDialog dialog = new AlertDialog.Builder(this).setTitle(R.string.passkey_relay_title).setMessage(R.string.passkey_relay_help).setView(input)
                .setNegativeButton(android.R.string.cancel, null).setPositiveButton(android.R.string.ok, null).create();
        form = dialog; secure(dialog);
        dialog.setOnShowListener(ignored -> dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(view -> {
            try {
                int id = Integer.parseInt(input.getText().toString());
                if (id < 0 || id > 65535 || (id > 1 && id < 256)) throw new NumberFormatException();
                getPreferences(MODE_PRIVATE).edit().putInt("relayId", id).apply(); dialog.dismiss();
            } catch (NumberFormatException error) { input.setError(getString(R.string.passkey_relay_invalid)); }
        })); dialog.show();
    }

    private void stopConnection() {
        connectionId++; handler.removeCallbacks(expireConnection);
        if (form != null) { form.dismiss(); form = null; }
        HybridSession previous = session; session = null;
        if (previous != null) previous.close();
        if (bluetooth != null) bluetooth.close();
        if (authenticator != null) authenticator.cancel();
        if (pendingCommand != null) Arrays.fill(pendingCommand, (byte) 0);
        pendingCommand = null; pendingQr = null;
        getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        if (status != null && alive && !busy) render();
    }

    private void lockVault() {
        application.lockVaults();
    }

    @Override public void onVaultLocked() {
        clearOutcome();
        listLoader.cancel(); accounts.removeAllViews(); search.setVisibility(View.GONE);
        // Invalidate requests immediately, without waiting on the vault's PBKDF2 monitor.
        final long expected = ++generation;
        busy = true;
        render();
        stopConnection();
        worker.execute(() -> {
            if (pendingExport != null) Arrays.fill(pendingExport, (byte) 0);
            pendingExport = null;
            runOnUiThread(() -> { if (alive && expected == generation) { busy = false; render(); drainPendingQr(); } });
        });
    }

    private void background(Work work, Runnable success) {
        if (busy) return;
        final long expected = generation;
        busy = true; render();
        worker.execute(() -> {
            boolean ok = false;
            try { work.run(); ok = true; } catch (Exception ignored) { }
            final boolean completed = ok;
            runOnUiThread(() -> {
                if (!alive || expected != generation) return;
                busy = false; render();
                if (completed) success.run(); else setStatus(getString(R.string.passkey_password_failed));
                drainPendingQr();
            });
        });
    }

    private void drainPendingQr() {
        if (!alive || vault == null || busy || !foreground || external || pendingQr == null) return;
        String qr = pendingQr; pendingQr = null;
        if (sessionOpen()) startConnection(qr);
    }

    private byte[] readDocument(Uri uri) throws IOException {
        if (!contentUri(uri)) throw new IOException("Invalid document");
        try (InputStream stream = getContentResolver().openInputStream(uri); ByteArrayOutputStream result = new ByteArrayOutputStream()) {
            if (stream == null) throw new IOException("Could not read document");
            byte[] buffer = new byte[4096];
            try {
                int count; while ((count = stream.read(buffer)) != -1) {
                    if (result.size() + count > PasskeyVault.MAX_FILE_SIZE) throw new IOException("Backup too large"); result.write(buffer, 0, count);
                } return result.toByteArray();
            } finally { Arrays.fill(buffer, (byte) 0); }
        }
    }

    private static boolean contentUri(Uri uri) { return uri != null && "content".equalsIgnoreCase(uri.getScheme()); }
    private void clearOutcome() {
        if (outcome == null) return;
        outcome.setText(""); outcome.setVisibility(View.GONE);
        connectionDetails.setVisibility(View.GONE);
        status.setVisibility(View.VISIBLE);
    }

    private void setStatus(String message) { if (alive && status != null) status.setText(message); }
    private void secure(AlertDialog dialog) { if (dialog.getWindow() != null) dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE); }
    private EditText passwordField(int hint) {
        EditText input = new EditText(this); input.setHint(hint); input.setSingleLine(true); input.setSaveEnabled(false);
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD); input.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO); VaultUi.trackInput(input); return input;
    }
    private static char[] readPassword(EditText input) { char[] result = new char[input.length()]; input.getText().getChars(0, result.length, result, 0); return result; }
    private LinearLayout column() { LinearLayout result = new LinearLayout(this); result.setOrientation(LinearLayout.VERTICAL); result.setPadding(dp(24), dp(24), dp(24), dp(24)); return result; }
    private int dp(int value) { return Math.round(value * getResources().getDisplayMetrics().density); }
}
