package net.pp3345.ykdroid;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.os.Build;
import android.os.Bundle;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;

/** App access and backup management, kept separate from everyday key use. */
public final class BackupCenterActivity extends Activity implements YkDroidApplication.LockListener {
    private Button timeout, lock, password, device;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state); getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        LinearLayout content=VaultUi.column(this); int padding=VaultUi.dp(this,20); content.setPadding(padding,0,padding,padding);
        android.widget.TextView help=VaultUi.text(this,getString(R.string.storage_help),15);
        help.setPadding(0,VaultUi.dp(this,12),0,0); content.addView(help);
        VaultUi.section(this,content,R.string.storage_app_lock);
        timeout=VaultUi.settingRow(this,content,R.string.auth_settings_auto_lock,"",
                ()->VaultUi.chooseTimeout(this,this::render));
        lock=VaultUi.settingRow(this,content,R.string.storage_lock_now,"",()->{
            VaultUi.app(this).lockVaults(); render();
        });
        device=VaultUi.settingRow(this,content,R.string.auth_settings_phone_unlock,"",()->{
            YkDroidApplication app=VaultUi.app(this);
            if(!app.deviceUnlock().enabled()) {
                startActivity(new Intent(this,VaultAccessActivity.class).putExtra(DeviceUnlockActivity.ENROLL,true));
            } else {
                device.setEnabled(false);
                app.vaultWorker().execute(()->{
                    boolean success=false;
                    try { app.deviceUnlock().clear(); success=true; } catch(Exception ignored) { }
                    final boolean cleared=success;
                    runOnUiThread(()->{
                        if(isFinishing() || isDestroyed()) return;
                        render();
                        if(!cleared) android.widget.Toast.makeText(this,R.string.device_unlock_failed,android.widget.Toast.LENGTH_LONG).show();
                    });
                });
            }
        });
        password=VaultUi.settingRow(this,content,R.string.storage_recovery_password,getString(R.string.storage_recovery_password_help),
                ()->startActivity(new Intent(this,ChangePasswordActivity.class)));
        VaultUi.section(this,content,R.string.storage_backups);
        android.widget.TextView backupHelp=VaultUi.text(this,getString(R.string.storage_backup_help),14);
        backupHelp.setPadding(0,VaultUi.dp(this,8),0,0); content.addView(backupHelp);
        if(Build.VERSION.SDK_INT>=33) {
            VaultUi.section(this,content,R.string.saved_type_passkey);
            VaultUi.settingRow(this,content,R.string.auth_backup_export,getString(R.string.storage_export_passkeys),
                    ()->VaultUi.open(this,PasskeyActivity.class,VaultUi.EXPORT));
            VaultUi.settingRow(this,content,R.string.auth_backup_restore,getString(R.string.storage_restore_passkeys),
                    ()->VaultUi.open(this,PasskeyActivity.class,VaultUi.IMPORT));
        }
        VaultUi.section(this,content,R.string.saved_type_hmac);
        VaultUi.settingRow(this,content,R.string.auth_backup_export,getString(R.string.storage_export_keepass),
                ()->VaultUi.open(this,KeyManagerActivity.class,VaultUi.EXPORT));
        VaultUi.settingRow(this,content,R.string.auth_backup_restore,getString(R.string.storage_restore_keepass),
                ()->VaultUi.open(this,KeyManagerActivity.class,VaultUi.IMPORT));
        VaultUi.settingRow(this,content,R.string.auth_backup_spare_key,getString(R.string.auth_backup_spare_key_help),
                ()->new AlertDialog.Builder(this).setTitle(R.string.auth_backup_spare_key).setMessage(R.string.backup_hardware_help)
                        .setPositiveButton(android.R.string.ok,null).show());
        ScrollView scroll=new ScrollView(this); scroll.addView(content);
        VaultUi.attach(this,scroll,getString(R.string.storage_title),3,null);
        VaultUi.app(this).listen(this); render();
    }
    private void render() {
        YkDroidApplication app=VaultUi.app(this);
        VaultUi.settingText(this,timeout,R.string.auth_settings_auto_lock,getString(R.string.auth_settings_timeout_value,VaultUi.timeoutLabel(this)));
        VaultUi.settingText(this,lock,R.string.storage_lock_now,getString(app.vaultOpen()?R.string.storage_lock_now_help:R.string.storage_locked));
        lock.setEnabled(app.vaultOpen());
        password.setEnabled(app.hasSharedVault());
        boolean enabled=app.deviceUnlock().enabled();
        int deviceDescription=enabled?R.string.auth_settings_phone_on:
                !DeviceUnlockStore.supported(this)?R.string.auth_settings_phone_unavailable:R.string.storage_phone_unlock_off;
        VaultUi.settingText(this,device,R.string.auth_settings_phone_unlock,getString(deviceDescription));
        device.setEnabled(app.hasSharedVault() && (enabled || DeviceUnlockStore.supported(this)));
    }
    @Override protected void onResume() { super.onResume(); render(); }
    @Override public void onBackPressed() { VaultUi.backToHome(this); }
    @Override public void onVaultLocked() { render(); }
    @Override protected void onDestroy() { VaultUi.app(this).unlisten(this); super.onDestroy(); }
    @Override public void onUserInteraction() { super.onUserInteraction(); VaultUi.app(this).userActivity(); }
}
