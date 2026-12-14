package net.pp3345.ykdroid;

import android.app.Activity;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.Handler;
import android.os.Looper;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import java.io.IOException;

/** A fresh system authentication is required for every locked-vault convenience unlock. */
public final class DeviceUnlockActivity extends Activity {
    static final String ENROLL="enable_device_unlock";
    private YkDroidApplication application;
    private DeviceUnlockStore store;
    private TextView status;
    private Button retry;
    private final Handler handler=new Handler(Looper.getMainLooper());
    private CancellationSignal cancellation;
    private boolean enrolling, authenticating, approved, resumed, busy;
    private volatile boolean alive=true;
    private long expected;
    private final Runnable authTimeout=()->{ cancelAuthentication(); fail(); };

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state); getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        application=VaultUi.app(this); store=application.deviceUnlock();
        enrolling=getIntent().getBooleanExtra(ENROLL,false);
        LinearLayout content=VaultUi.column(this); int padding=VaultUi.dp(this,24);
        content.setPadding(padding,padding,padding,padding);
        content.addView(VaultUi.text(this,getString(enrolling?R.string.device_unlock_enable:R.string.device_unlock_title),26));
        status=VaultUi.text(this,getString(R.string.device_unlock_help),16); content.addView(status);
        retry=new Button(this); retry.setText(R.string.device_unlock_title); retry.setOnClickListener(view->begin()); content.addView(retry);
        Button cancel=new Button(this); cancel.setText(android.R.string.cancel); cancel.setOnClickListener(view->finish()); content.addView(cancel);
        setContentView(content);
        if(!DeviceUnlockStore.supported(this)) { retry.setEnabled(false); status.setText(R.string.device_unlock_unavailable); return; }
        // Recreated activities never reuse a previous authentication callback.
        if(state==null) begin();
    }
    private void begin() {
        if(busy || authenticating || !alive) return;
        if(enrolling && !application.vaultOpen()) { fail(); return; }
        expected=application.sessionGeneration(); busy=true; retry.setEnabled(false);
        application.vaultWorker().execute(()->{
            boolean ready=false;
            try { check(); if(enrolling) store.prepare(); ready=true; } catch(Exception ignored) { }
            final boolean success=ready;
            runOnUiThread(()->{
                if(!alive) return;
                busy=false;
                if(!success || expected!=application.sessionGeneration()) { fail(); return; }
                prompt();
            });
        });
    }
    @android.annotation.TargetApi(30)
    private void prompt() {
        if(android.os.Build.VERSION.SDK_INT<30) { fail(); return; }
        authenticating=true; cancellation=new CancellationSignal();
        final CancellationSignal attempt=cancellation;
        handler.postDelayed(authTimeout,120000);
        new BiometricPrompt.Builder(this).setTitle(getString(R.string.device_unlock_title))
                .setSubtitle(getString(R.string.device_unlock_system_help))
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG|BiometricManager.Authenticators.DEVICE_CREDENTIAL)
                .build().authenticate(cancellation,getMainExecutor(),new BiometricPrompt.AuthenticationCallback() {
                    @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                        if(!alive || !authenticating || cancellation!=attempt) return;
                        authenticating=false; approved=true; handler.removeCallbacks(authTimeout);
                        if(resumed) complete();
                    }
                    @Override public void onAuthenticationError(int code,CharSequence message) {
                        if(!alive || !authenticating || cancellation!=attempt) return;
                        authenticating=false; handler.removeCallbacks(authTimeout); fail();
                    }
                });
    }
    private void complete() {
        if(!approved || busy || !alive) return;
        approved=false; busy=true; status.setText(R.string.shared_unlocking);
        application.vaultWorker().execute(()->{
            boolean success=false;
            try {
                check();
                if(!enrolling) {
                    try(DeviceUnlockData data=store.load()) { check(); application.sharedVault().unlockWithDevice(data); }
                }
                check();
                try(DeviceUnlockData data=application.sharedVault().deviceUnlockData()) {
                    check(); store.save(data,this::check);
                }
                check(); success=true;
            } catch(Exception ignored) { }
            final boolean completed=success;
            runOnUiThread(()->{
                if(!alive) return;
                busy=false;
                if(completed && expected==application.sessionGeneration()) {
                    application.passkeysUnlocked(expected); setResult(RESULT_OK); finish();
                } else { application.lockVaults(); fail(); }
            });
        });
    }
    private void check() throws IOException {
        if(!alive || expected!=application.sessionGeneration()) throw new IOException("Phone unlock cancelled");
    }
    private void fail() {
        approved=false; status.setText(R.string.device_unlock_failed); retry.setEnabled(!enrolling || application.vaultOpen());
    }
    private void cancelAuthentication() {
        authenticating=false; approved=false; handler.removeCallbacks(authTimeout);
        if(cancellation!=null) cancellation.cancel();
    }
    @Override protected void onResume() { super.onResume(); resumed=true; if(approved) complete(); }
    @Override protected void onStop() {
        resumed=false;
        // Android's PIN screen may cover this activity. Only that pending system prompt
        // may survive onStop, and it has a bounded lifetime; no secrets open in background.
        if(busy) application.lockVaults();
        super.onStop();
    }
    @Override protected void onDestroy() {
        alive=false; cancelAuthentication(); if(busy) application.lockVaults(); super.onDestroy();
    }
}
