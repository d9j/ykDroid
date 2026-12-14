package net.pp3345.ykdroid;

import android.app.Activity;
import android.app.KeyguardManager;
import android.content.Intent;
import android.content.ComponentName;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.view.WindowManager;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.util.Arrays;
import net.pp3345.ykdroid.backup.HmacProfile;
import net.pp3345.ykdroid.yubikey.HmacChallenge;

/** Internal, caller-bound key picker. Every response requires a fresh system screen-lock approval. */
public final class SavedKeyResponseActivity extends Activity implements YkDroidApplication.LockListener {
    static final String CALLER="requesting_package";
    private static final int UNLOCK=1;
    private int approvalRequest=100;
    private final Handler handler=new Handler(Looper.getMainLooper());
    private final Runnable expire=this::finish;
    private byte[] challenge;
    private String selected;
    private long sessionGeneration, appGeneration, approvalDeadline, requestDeadline;
    private boolean external, awaitingApproval, approved, resumed;
    private TextView status;
    private LinearLayout keys;
    private boolean registered;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state); getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        ComponentName parent=getCallingActivity();
        if(state!=null || parent==null || !getPackageName().equals(parent.getPackageName())
                || !ChallengeResponseActivity.class.getName().equals(parent.getClassName())) { finish(); return; }
        byte[] incoming=getIntent().getByteArrayExtra("challenge");
        String caller=getIntent().getStringExtra(CALLER);
        if(!HmacChallenge.isValid(incoming) || caller==null || caller.isEmpty() || caller.length()>255) { finish(); return; }
        challenge=incoming.clone(); getIntent().removeExtra("challenge");
        LinearLayout content=VaultUi.column(this); int padding=VaultUi.dp(this,24); content.setPadding(padding,padding,padding,padding);
        content.addView(VaultUi.text(this,getString(R.string.saved_request_title),24));
        // Package identity comes from Activity.getCallingPackage(), never an external extra.
        content.addView(VaultUi.text(this,getString(R.string.saved_request_caller,caller),16));
        content.addView(VaultUi.text(this,getString(R.string.saved_request_help),15));
        status=VaultUi.text(this,"",15); content.addView(status);
        keys=VaultUi.column(this); content.addView(keys);
        VaultUi.action(this,content,android.R.string.cancel,this::finish);
        ScrollView scroll=new ScrollView(this); scroll.addView(content); setContentView(scroll);
        VaultUi.app(this).listen(this); registered=true;
        requestDeadline=SystemClock.elapsedRealtime()+120000; handler.postDelayed(expire,120000); render();
    }
    private void render() {
        if(keys==null || awaitingApproval || approved) return;
        keys.removeAllViews();
        if(!VaultUi.app(this).vaultOpen()) {
            status.setText(R.string.saved_request_unlock);
            VaultUi.action(this,keys,R.string.vault_unlock_short,()->{
                external=true; startActivityForResult(new Intent(this,VaultAccessActivity.class),UNLOCK);
            }); return;
        }
        status.setText(R.string.saved_request_choose);
        for(HmacProfile profile:VaultSession.profiles()) {
            android.widget.Button button=new android.widget.Button(this); button.setText(profile.getLabel()); button.setAllCaps(false);
            String id=profile.getId(); button.setOnClickListener(view->approve(id)); keys.addView(button);
        }
        if(keys.getChildCount()==0) status.setText(R.string.saved_request_empty);
    }
    private void approve(String id) {
        if(awaitingApproval || approved || !VaultUi.app(this).vaultOpen() || isFinishing()) return;
        if(SystemClock.elapsedRealtime()>=requestDeadline) { finish(); return; }
        KeyguardManager manager=(KeyguardManager)getSystemService(KEYGUARD_SERVICE);
        Intent confirm=manager==null?null:manager.createConfirmDeviceCredentialIntent(getString(R.string.saved_request_approve),getString(R.string.saved_request_system_help));
        if(confirm==null) { status.setText(R.string.passkey_device_lock); return; }
        selected=id; sessionGeneration=VaultSession.generation(); appGeneration=VaultUi.app(this).sessionGeneration();
        approvalDeadline=SystemClock.elapsedRealtime()+60000; awaitingApproval=true; external=true;
        startActivityForResult(confirm,++approvalRequest);
    }
    @Override protected void onActivityResult(int request,int result,Intent data) {
        super.onActivityResult(request,result,data);
        if(request!=UNLOCK && request!=approvalRequest) return;
        external=false;
        if(isFinishing() || SystemClock.elapsedRealtime()>=requestDeadline) { finish(); return; }
        if(request==approvalRequest) {
            approved=awaitingApproval && result==RESULT_OK && SystemClock.elapsedRealtime()<approvalDeadline;
            awaitingApproval=false;
            if(!approved) { selected=null; render(); return; }
            if(resumed) respond();
        } else if(request==UNLOCK) render();
    }
    private void respond() {
        if(!approved || selected==null || !resumed || isFinishing() || isDestroyed()) return;
        approved=false;
        byte[] response=null;
        try {
            YkDroidApplication app=VaultUi.app(this); app.checkExpiry();
            if(!app.vaultOpen() || app.sessionGeneration()!=appGeneration || SystemClock.elapsedRealtime()>=approvalDeadline
                    || SystemClock.elapsedRealtime()>=requestDeadline) {
                finish(); return;
            }
            // This bounded operation only computes HMAC over at most 64 bytes; no disk or KDF.
            response=SavedKeyResponder.respond(selected,challenge,sessionGeneration);
            setResult(RESULT_OK,new Intent().putExtra("response",response.clone())); finish();
        } catch(Exception ignored) { status.setText(R.string.saved_request_failed); selected=null; }
        finally { if(response!=null) Arrays.fill(response,(byte)0); }
    }
    @Override protected void onResume() { super.onResume(); resumed=true; if(approved) respond(); else render(); }
    @Override protected void onStop() { resumed=false; if(!external) finish(); super.onStop(); }
    @Override public void onVaultLocked() { approved=false; awaitingApproval=false; selected=null; render(); }
    @Override protected void onDestroy() {
        handler.removeCallbacksAndMessages(null);
        if(registered) VaultUi.app(this).unlisten(this);
        if(challenge!=null) Arrays.fill(challenge,(byte)0); challenge=null; selected=null;
        super.onDestroy();
    }
    @Override public void onUserInteraction() { super.onUserInteraction(); VaultUi.app(this).userActivity(); }
}
