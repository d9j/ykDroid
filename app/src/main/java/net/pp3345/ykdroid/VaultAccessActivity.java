package net.pp3345.ykdroid;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.text.InputType;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import net.pp3345.ykdroid.backup.KeyVaultStore;
import java.util.Arrays;

/** App access, password enrollment and one-time legacy-store authentication. */
public final class VaultAccessActivity extends Activity {
    static final String ENTRY="app_entry_authentication";
    private static final String DEVICE_ATTEMPTED="entry_device_attempted";
    private static final String ENROLLMENT_PENDING="phone_enrollment_pending";
    private YkDroidApplication application;
    private EditText password, confirm, oldPasskeys, oldProfiles;
    private TextView status, title, migration;
    private Button submit, recover, closeButton;
    private Button device;
    private CheckBox enableDevice;
    private boolean enrolling, entry, deviceAttempted, resumed;
    private static final int DEVICE_REQUEST=42;
    private ProgressBar progress;
    private boolean setup, busy;
    private volatile boolean alive=true;
    @Override protected void onCreate(Bundle state) {
        super.onCreate(state); getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        application=VaultUi.app(this); setup=!application.hasSharedVault();
        entry=getIntent().getBooleanExtra(ENTRY,false);
        deviceAttempted=state!=null && state.getBoolean(DEVICE_ATTEMPTED,false);
        enrolling=state!=null && state.getBoolean(ENROLLMENT_PENDING,false);
        LinearLayout content=VaultUi.column(this); int spacing=VaultUi.dp(this,24);
        content.setPadding(spacing,spacing,spacing,spacing);
        title=VaultUi.text(this,getString(titleResource()),26);
        content.addView(title);
        boolean deviceSupported=DeviceUnlockStore.supported(this);
        boolean deviceEnabled=application.deviceUnlock().enabled();
        boolean requirePassword=getIntent().getBooleanExtra(DeviceUnlockActivity.ENROLL,false);
        boolean preferDevice=!setup && deviceSupported && deviceEnabled && !requirePassword;
        int help=entry?(setup?R.string.app_access_setup_help:preferDevice?R.string.app_access_phone_help:R.string.app_access_password_help):R.string.shared_password_help;
        TextView passwordHelp=VaultUi.text(this,getString(help),16); content.addView(passwordHelp);
        device=new Button(this); device.setText(R.string.device_unlock_title);
        device.setVisibility(preferDevice?View.VISIBLE:View.GONE);
        device.setOnClickListener(view->openDeviceUnlock());
        content.addView(device);
        password=field(content,R.string.shared_password);
        confirm=field(content,R.string.confirm_password); confirm.setVisibility(setup?View.VISIBLE:View.GONE);
        boolean legacyPasskeys=setup && application.hasPasskeyVault();
        boolean legacyProfiles=setup && new KeyVaultStore(this).exists();
        migration=VaultUi.text(this,getString(R.string.shared_migration_help),15);
        migration.setVisibility(legacyPasskeys || legacyProfiles?View.VISIBLE:View.GONE); content.addView(migration);
        oldPasskeys=field(content,R.string.old_passkey_password); oldPasskeys.setVisibility(legacyPasskeys?View.VISIBLE:View.GONE);
        oldProfiles=field(content,R.string.old_profile_password); oldProfiles.setVisibility(legacyProfiles?View.VISIBLE:View.GONE);
        enableDevice=new CheckBox(this); enableDevice.setText(R.string.device_unlock_enable);
        enableDevice.setVisibility(deviceSupported && (!deviceEnabled || requirePassword)?View.VISIBLE:View.GONE);
        enableDevice.setChecked(enableDevice.getVisibility()==View.VISIBLE); content.addView(enableDevice);
        TextView phoneHelp=VaultUi.text(this,getString(R.string.device_unlock_help),14);
        phoneHelp.setVisibility(enableDevice.getVisibility()); content.addView(phoneHelp);
        status=VaultUi.text(this,"",14); status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE); content.addView(status);
        progress=new ProgressBar(this); progress.setVisibility(View.GONE); content.addView(progress);
        submit=new Button(this); submit.setText(submitResource());
        VaultUi.primary(submit);
        submit.setOnClickListener(view->unlock()); content.addView(submit);
        Button fallback=new Button(this); fallback.setText(R.string.device_unlock_use_password);
        fallback.setVisibility(preferDevice?View.VISIBLE:View.GONE); content.addView(fallback);
        if(preferDevice) { password.setVisibility(View.GONE); if(!entry) passwordHelp.setVisibility(View.GONE); submit.setVisibility(View.GONE); }
        fallback.setOnClickListener(view->{
            password.setVisibility(View.VISIBLE); passwordHelp.setVisibility(View.VISIBLE); submit.setVisibility(View.VISIBLE);
            if(entry) passwordHelp.setText(R.string.app_access_password_help);
            fallback.setVisibility(View.GONE); password.requestFocus();
        });
        recover=new Button(this); recover.setText(entry?R.string.app_access_restore:R.string.recovery_title); recover.setVisibility(setup?View.GONE:View.VISIBLE);
        recover.setOnClickListener(view->startActivity(new Intent(this,VaultRecoveryActivity.class))); content.addView(recover);
        closeButton=new Button(this); closeButton.setText(entry?R.string.app_access_close:android.R.string.cancel); closeButton.setOnClickListener(view->cancel()); content.addView(closeButton);
        ScrollView scroll=new ScrollView(this); scroll.setFillViewport(true); scroll.addView(content); setContentView(scroll);
    }
    @Override protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        if(intent.getBooleanExtra(ENTRY,false)) {
            entry=true; getIntent().putExtra(ENTRY,true);
            title.setText(titleResource()); submit.setText(submitResource());
            recover.setText(R.string.app_access_restore); closeButton.setText(R.string.app_access_close);
        }
    }
    private int titleResource() {
        return entry?(setup?R.string.app_access_setup_title:R.string.app_access_title):(setup?R.string.shared_setup_title:R.string.vault_unlock_short);
    }
    private int submitResource() {
        return entry?(setup?R.string.app_access_setup:R.string.app_access_unlock):(setup?R.string.shared_setup_title:R.string.vault_unlock_short);
    }
    private void openDeviceUnlock() {
        if(busy || !alive || isFinishing()) return;
        clear(); enrolling=false; deviceAttempted=true;
        startActivityForResult(new Intent(this,DeviceUnlockActivity.class).putExtra(ENTRY,entry),DEVICE_REQUEST);
    }
    @Override protected void onResume() {
        super.onResume(); resumed=true;
        if(!application.activeAccess(this)) { finish(); return; }
        if(entry && !enrolling && !busy && application.vaultOpen()) { completeAccess(); return; }
        if(entry && !deviceAttempted && device.getVisibility()==View.VISIBLE) {
            // One automatic system prompt per entry. Denial/cancellation leaves the
            // password fallback available rather than opening another prompt.
            deviceAttempted=true;
            getWindow().getDecorView().post(()->{
                if(!alive || !resumed || busy || isFinishing() || !application.activeAccess(this)) return;
                application.checkExpiry();
                if(application.vaultOpen()) { completeAccess(); return; }
                if(DeviceUnlockStore.supported(this) && application.deviceUnlock().enabled()) openDeviceUnlock();
            });
        }
    }
    @Override protected void onPause() { resumed=false; super.onPause(); }
    @Override protected void onSaveInstanceState(Bundle state) {
        state.putBoolean(DEVICE_ATTEMPTED,deviceAttempted);
        state.putBoolean(ENROLLMENT_PENDING,enrolling); super.onSaveInstanceState(state);
    }
    private void completeAccess() { setResult(RESULT_OK); finish(); }
    private void cancel() {
        clear();
        if(entry) application.cancelAppAccess(this);
        else finish();
    }
    @Override public void onBackPressed() { cancel(); }
    private EditText field(LinearLayout content,int hint) {
        EditText value=new EditText(this); value.setHint(hint); value.setSingleLine(true); value.setSaveEnabled(false);
        value.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_PASSWORD);
        if(android.os.Build.VERSION.SDK_INT>=26) value.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        VaultUi.trackInput(value); content.addView(value); return value;
    }
    private void unlock() {
        if(busy) return;
        final char[] master=read(password), confirmation=read(confirm), p=read(oldPasskeys), h=read(oldProfiles);
        boolean valid=master.length>0 && master.length<=1024;
        if(setup) valid &= master.length>=PasswordPolicy.MIN_LENGTH && Arrays.equals(master,confirmation);
        if(setup && oldPasskeys.getVisibility()==View.VISIBLE) valid &= p.length>0 && p.length<=1024;
        if(setup && oldProfiles.getVisibility()==View.VISIBLE) valid &= h.length>0 && h.length<=1024;
        Arrays.fill(confirmation,'\0');
        if(!valid) { Arrays.fill(master,'\0'); Arrays.fill(p,'\0'); Arrays.fill(h,'\0'); status.setText(R.string.shared_password_invalid); return; }
        final boolean enable=enableDevice.getVisibility()==View.VISIBLE && enableDevice.isChecked();
        clear(); busy=true; submit.setEnabled(false); recover.setEnabled(false); device.setEnabled(false); progress.setVisibility(View.VISIBLE); status.setText(R.string.shared_unlocking);
        final long expected=application.sessionGeneration();
        application.vaultWorker().execute(()->{
            boolean success=false;
            try {
                if(!alive || expected!=application.sessionGeneration()) throw new java.io.IOException("Session expired");
                if(setup) application.sharedVault().setup(master,p,h); else application.sharedVault().unlock(master);
                success=true;
            } catch(Exception ignored) { }
            finally { Arrays.fill(master,'\0'); Arrays.fill(p,'\0'); Arrays.fill(h,'\0'); }
            final boolean completed=success;
            runOnUiThread(()->{
                if(!alive) return;
                busy=false; submit.setEnabled(true); recover.setEnabled(true); device.setEnabled(true); progress.setVisibility(View.GONE);
                if(completed && expected==application.sessionGeneration()) {
                    application.passkeysUnlocked(expected);
                    if(enable) {
                        showExistingVault();
                        enrolling=true;
                        startActivityForResult(new Intent(this,DeviceUnlockActivity.class).putExtra(DeviceUnlockActivity.ENROLL,true),DEVICE_REQUEST);
                    } else completeAccess();
                } else {
                    application.lockVaults(); setup=!application.hasSharedVault();
                    if(!setup) showExistingVault();
                    status.setText(R.string.shared_unlock_failed);
                }
            });
        });
    }
    private static char[] read(EditText field) { char[] value=new char[field.length()]; field.getText().getChars(0,value.length,value,0); return value; }
    private void showExistingVault() {
        setup=false; recover.setVisibility(View.VISIBLE);
        title.setText(titleResource()); submit.setText(submitResource());
        confirm.setVisibility(View.GONE); migration.setVisibility(View.GONE);
        oldPasskeys.setVisibility(View.GONE); oldProfiles.setVisibility(View.GONE);
    }
    @Override protected void onActivityResult(int request,int result,Intent data) {
        super.onActivityResult(request,result,data);
        application.checkExpiry();
        if(request==DEVICE_REQUEST && application.vaultOpen() && (result==RESULT_OK || enrolling)) completeAccess();
        else if(request==DEVICE_REQUEST) status.setText(R.string.device_unlock_fallback);
    }
    private void clear() { password.getText().clear(); confirm.getText().clear(); oldPasskeys.getText().clear(); oldProfiles.getText().clear(); }
    @Override protected void onStop() { clear(); if(busy) application.lockVaults(); super.onStop(); }
    @Override protected void onDestroy() { alive=false; if(busy) application.lockVaults(); super.onDestroy(); }
    @Override public void onUserInteraction() { super.onUserInteraction(); if(application!=null) application.userActivity(); }
}
