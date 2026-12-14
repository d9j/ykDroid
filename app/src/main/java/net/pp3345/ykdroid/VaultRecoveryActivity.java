package net.pp3345.ykdroid;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.text.InputType;
import android.view.View;
import android.view.WindowManager;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import net.pp3345.ykdroid.backup.BackupCodec;
import net.pp3345.ykdroid.fido.PasskeyVault;

/** Explicit replacement of one store from a portable backup, including while locked. */
public final class VaultRecoveryActivity extends Activity {
    private static final int PICK_BACKUP=1;
    private YkDroidApplication application;
    private Spinner kind;
    private EditText master, backupPassword;
    private Button choose, restore;
    private TextView file, status;
    private ProgressBar progress;
    private Uri document;
    private boolean busy;
    private volatile boolean alive=true;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state); getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        application=VaultUi.app(this);
        if(!application.hasSharedVault()) { finish(); return; }
        LinearLayout content=VaultUi.column(this); int padding=VaultUi.dp(this,24);
        content.setPadding(padding,padding,padding,padding);
        content.addView(VaultUi.text(this,getString(R.string.recovery_title),26));
        content.addView(VaultUi.text(this,getString(R.string.recovery_help),16));
        kind=new Spinner(this);
        kind.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,
                new String[]{getString(R.string.recovery_passkeys),getString(R.string.recovery_profiles)}));
        content.addView(kind);
        choose=new Button(this); choose.setText(R.string.recovery_choose);
        choose.setOnClickListener(view->startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"),PICK_BACKUP)); content.addView(choose);
        file=VaultUi.text(this,getString(R.string.recovery_no_file),14); content.addView(file);
        master=field(content,R.string.shared_password); backupPassword=field(content,R.string.backup_password);
        status=VaultUi.text(this,"",14); status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE); content.addView(status);
        progress=new ProgressBar(this); progress.setVisibility(View.GONE); content.addView(progress);
        restore=new Button(this); restore.setText(R.string.recovery_replace); restore.setOnClickListener(view->restore()); content.addView(restore);
        Button done=new Button(this); done.setText(R.string.recovery_back); done.setOnClickListener(view->finish()); content.addView(done);
        ScrollView scroll=new ScrollView(this); scroll.setFillViewport(true); scroll.addView(content); setContentView(scroll);
    }
    private EditText field(LinearLayout content,int hint) {
        EditText value=new EditText(this); value.setHint(hint); value.setSingleLine(true); value.setSaveEnabled(false);
        value.setInputType(InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_PASSWORD);
        if(android.os.Build.VERSION.SDK_INT>=26) value.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        VaultUi.trackInput(value); content.addView(value); return value;
    }
    @Override protected void onActivityResult(int request,int result,Intent data) {
        super.onActivityResult(request,result,data);
        if(request!=PICK_BACKUP || result!=RESULT_OK || data==null) return;
        Uri selected=data.getData();
        if(selected==null || !"content".equals(selected.getScheme())) { status.setText(R.string.backup_invalid_document); return; }
        document=selected; file.setText(R.string.recovery_file_selected); status.setText("");
    }
    private void restore() {
        if(busy) return;
        final char[] entered=read(master), original=read(backupPassword);
        if(document==null || entered.length<1 || entered.length>1024 || original.length<1 || original.length>1024) {
            Arrays.fill(entered,'\0'); Arrays.fill(original,'\0'); status.setText(R.string.recovery_required); return;
        }
        final Uri selected=document;
        final SharedVault.BackupKind selectedKind=kind.getSelectedItemPosition()==0?SharedVault.BackupKind.PASSKEYS:SharedVault.BackupKind.PROFILES;
        clear(); setBusy(true); status.setText(R.string.recovery_working);
        application.lockVaults(); final long expected=application.sessionGeneration();
        application.vaultWorker().execute(()->{
            boolean success=false; byte[] bytes=null;
            try {
                checkRequest(expected); bytes=readDocument(selected); checkRequest(expected);
                application.sharedVault().restore(selectedKind,entered,bytes,original,()->checkRequest(expected)); success=true;
            } catch(Exception ignored) { }
            finally { Arrays.fill(entered,'\0'); Arrays.fill(original,'\0'); if(bytes!=null) Arrays.fill(bytes,(byte)0); }
            final boolean completed=success;
            runOnUiThread(()->{
                if(!alive) return;
                setBusy(false); status.setText(completed?R.string.recovery_restored:R.string.recovery_failed);
            });
        });
    }
    private void checkRequest(long expected) throws IOException {
        if(!alive || expected!=application.sessionGeneration()) throw new IOException("Recovery cancelled");
    }
    private byte[] readDocument(Uri uri) throws IOException {
        int limit=Math.max(BackupCodec.MAX_FILE_SIZE,PasskeyVault.MAX_FILE_SIZE);
        try(InputStream input=getContentResolver().openInputStream(uri); ByteArrayOutputStream output=new ByteArrayOutputStream()) {
            if(input==null) throw new IOException("Backup unavailable");
            byte[] buffer=new byte[4096];
            try {
                int count;
                while((count=input.read(buffer))!=-1) {
                    if(output.size()+count>limit) throw new IOException("Backup too large");
                    output.write(buffer,0,count);
                }
                return output.toByteArray();
            } finally { Arrays.fill(buffer,(byte)0); }
        }
    }
    private void setBusy(boolean value) {
        busy=value; choose.setEnabled(!value); restore.setEnabled(!value); kind.setEnabled(!value);
        master.setEnabled(!value); backupPassword.setEnabled(!value); progress.setVisibility(value?View.VISIBLE:View.GONE);
    }
    private static char[] read(EditText field) { char[] value=new char[field.length()]; field.getText().getChars(0,value.length,value,0); return value; }
    private void clear() { if(master!=null) master.getText().clear(); if(backupPassword!=null) backupPassword.getText().clear(); }
    @Override protected void onStop() { clear(); if(busy) application.lockVaults(); super.onStop(); }
    @Override protected void onDestroy() { alive=false; if(busy) application.lockVaults(); super.onDestroy(); }
    @Override public void onUserInteraction() { super.onUserInteraction(); if(application!=null) application.userActivity(); }
}
