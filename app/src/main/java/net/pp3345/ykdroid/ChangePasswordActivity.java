package net.pp3345.ykdroid;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.text.InputType;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import java.io.IOException;
import java.util.Arrays;

/** Reauthenticates and changes the master password without exporting or replacing credentials. */
public final class ChangePasswordActivity extends Activity {
    private YkDroidApplication application;
    private EditText current, next, confirm;
    private Button save, unlock;
    private TextView status;
    private ProgressBar progress;
    private boolean busy;
    private volatile boolean alive=true;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state); getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        application=VaultUi.app(this);
        if(!application.hasSharedVault()) { finish(); return; }
        LinearLayout content=VaultUi.column(this); int padding=VaultUi.dp(this,24);
        content.setPadding(padding,padding,padding,padding);
        content.addView(VaultUi.text(this,getString(R.string.change_password_title),26));
        content.addView(VaultUi.text(this,getString(R.string.change_password_help),16));
        current=field(content,R.string.current_master_password);
        next=field(content,R.string.new_master_password); confirm=field(content,R.string.confirm_password);
        status=VaultUi.text(this,"",14); status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE); content.addView(status);
        progress=new ProgressBar(this); progress.setVisibility(View.GONE); content.addView(progress);
        save=new Button(this); save.setText(R.string.change_password_title); save.setOnClickListener(view->save()); content.addView(save);
        unlock=new Button(this); unlock.setText(R.string.vault_unlock_short); unlock.setVisibility(View.GONE);
        unlock.setOnClickListener(view->{ startActivity(new Intent(this,VaultAccessActivity.class)); finish(); }); content.addView(unlock);
        Button back=new Button(this); back.setText(android.R.string.cancel); back.setOnClickListener(view->finish()); content.addView(back);
        ScrollView scroll=new ScrollView(this); scroll.setFillViewport(true); scroll.addView(content); setContentView(scroll);
    }
    private EditText field(LinearLayout content,int hint) {
        EditText field=new EditText(this); field.setHint(hint); field.setSingleLine(true); field.setSaveEnabled(false);
        field.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_PASSWORD);
        if(android.os.Build.VERSION.SDK_INT>=26) field.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        VaultUi.trackInput(field); content.addView(field); return field;
    }
    private void save() {
        if(busy) return;
        final char[] oldPassword=read(current), newPassword=read(next), confirmation=read(confirm);
        boolean valid=oldPassword.length>0 && oldPassword.length<=1024 && newPassword.length>=PasswordPolicy.MIN_LENGTH
                && newPassword.length<=1024 && Arrays.equals(newPassword,confirmation);
        Arrays.fill(confirmation,'\0');
        if(!valid) {
            Arrays.fill(oldPassword,'\0'); Arrays.fill(newPassword,'\0'); status.setText(R.string.change_password_invalid); return;
        }
        clear(); setBusy(true); status.setText(R.string.change_password_working);
        application.lockVaults(); final long expected=application.sessionGeneration();
        application.vaultWorker().execute(()->{
            boolean success=false;
            try {
                application.sharedVault().changePassword(oldPassword,newPassword,()->{
                    if(!alive || expected!=application.sessionGeneration()) throw new IOException("Password change cancelled");
                });
                // Fingerprint binding also rejects any stale envelope if cleanup fails.
                try { application.deviceUnlock().clear(); } catch(Exception ignored) { }
                success=true;
            } catch(Exception ignored) { }
            finally { Arrays.fill(oldPassword,'\0'); Arrays.fill(newPassword,'\0'); }
            final boolean completed=success;
            runOnUiThread(()->{
                if(!alive) return;
                setBusy(false); status.setText(completed?R.string.change_password_saved:R.string.change_password_failed);
                if(completed) {
                    current.setVisibility(View.GONE); next.setVisibility(View.GONE); confirm.setVisibility(View.GONE);
                    save.setVisibility(View.GONE); unlock.setVisibility(View.VISIBLE);
                }
            });
        });
    }
    private void setBusy(boolean value) {
        busy=value; save.setEnabled(!value); current.setEnabled(!value); next.setEnabled(!value); confirm.setEnabled(!value);
        progress.setVisibility(value?View.VISIBLE:View.GONE);
    }
    private static char[] read(EditText field) { char[] value=new char[field.length()]; field.getText().getChars(0,value.length,value,0); return value; }
    private void clear() { if(current!=null) current.getText().clear(); if(next!=null) next.getText().clear(); if(confirm!=null) confirm.getText().clear(); }
    @Override protected void onStop() { clear(); if(busy) application.lockVaults(); super.onStop(); }
    @Override protected void onDestroy() { alive=false; if(busy) application.lockVaults(); super.onDestroy(); }
    @Override public void onUserInteraction() { super.onUserInteraction(); if(application!=null) application.userActivity(); }
}
