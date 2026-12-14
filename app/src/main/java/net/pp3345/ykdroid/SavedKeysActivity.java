package net.pp3345.ykdroid;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.os.Bundle;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.PopupMenu;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import java.util.List;
import java.util.Locale;
import java.io.IOException;
import net.pp3345.ykdroid.backup.HmacProfile;
import net.pp3345.ykdroid.backup.KeyVaultStore;

/** One searchable inventory; only display metadata reaches this screen. */
public final class SavedKeysActivity extends Activity implements YkDroidApplication.LockListener {
    private LinearLayout rows;
    private EditText search;
    private TextView status;
    private Button add;
    private ProgressBar progress;
    private PasskeyListLoader loader;
    private volatile boolean resumed;
    private volatile long deleteRequest;
    private boolean deleting;
    private int deletingMessage=R.string.saved_deleting;
    private KeyVaultStore hmacStore;
    private AlertDialog dialog;
    private PopupMenu popup;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state); getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        YkDroidApplication app=VaultUi.app(this); loader=new PasskeyListLoader(app.passkeys(),app.vaultWorker(),this::runOnUiThread);
        hmacStore=new KeyVaultStore(getApplicationContext());
        LinearLayout content=VaultUi.column(this); int padding=VaultUi.dp(this,16); content.setPadding(padding,0,padding,padding);
        LinearLayout heading=new LinearLayout(this); heading.setGravity(Gravity.CENTER_VERTICAL);
        TextView label=VaultUi.text(this,getString(R.string.auth_saved_heading),14); label.setTextColor(Color.parseColor("#49454F"));
        heading.addView(label,new LinearLayout.LayoutParams(0,-2,1));
        add=new Button(this,null,android.R.attr.borderlessButtonStyle); add.setText(R.string.auth_saved_add); add.setAllCaps(false);
        add.setTextColor(Color.parseColor("#6750A4")); add.setMinWidth(0); add.setMinimumWidth(0); add.setOnClickListener(view->addKey());
        heading.addView(add,new LinearLayout.LayoutParams(-2,VaultUi.dp(this,48))); content.addView(heading);
        status=VaultUi.text(this,"",14); status.setTextColor(Color.parseColor("#49454F"));
        status.setPadding(0,0,0,VaultUi.dp(this,12)); content.addView(status);
        search=new EditText(this); search.setHint(R.string.saved_search); search.setTextSize(15); search.setSingleLine(true); search.setSaveEnabled(false);
        search.setTextColor(Color.parseColor("#1D1B20")); search.setHintTextColor(Color.parseColor("#49454F"));
        search.setPadding(VaultUi.dp(this,16),0,VaultUi.dp(this,16),0);
        GradientDrawable searchBackground=new GradientDrawable(); searchBackground.setColor(Color.parseColor("#F3EDF7"));
        searchBackground.setCornerRadius(VaultUi.dp(this,24)); search.setBackground(searchBackground);
        if(Build.VERSION.SDK_INT>=26) search.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        content.addView(search,new LinearLayout.LayoutParams(-1,VaultUi.dp(this,48))); VaultUi.search(search,this::render);
        progress=new ProgressBar(this); LinearLayout.LayoutParams progressParams=new LinearLayout.LayoutParams(VaultUi.dp(this,32),VaultUi.dp(this,32));
        progressParams.gravity=Gravity.CENTER_HORIZONTAL; progressParams.topMargin=VaultUi.dp(this,12); content.addView(progress,progressParams);
        rows=VaultUi.column(this); ScrollView scroll=new ScrollView(this); scroll.addView(rows);
        LinearLayout.LayoutParams listParams=new LinearLayout.LayoutParams(-1,0,1); listParams.topMargin=VaultUi.dp(this,8);
        content.addView(scroll,listParams);
        VaultUi.attach(this,content,getString(R.string.nav_saved_keys),1,this::showMore); app.listen(this);
    }
    private void showMore() {
        VaultUi.showOverflow(this,new String[]{getString(R.string.storage_title)},new Runnable[]{()->
                startActivity(new Intent(this,BackupCenterActivity.class))});
    }
    private void addKey() {
        AddKeySheet.show(this);
    }
    private void render() {
        loader.cancel(); rows.removeAllViews(); progress.setVisibility(View.GONE);
        YkDroidApplication app=VaultUi.app(this); boolean open=app.vaultOpen();
        search.setVisibility(open?View.VISIBLE:View.GONE);
        add.setEnabled(open && !deleting);
        status.setText(open?R.string.auth_saved_intro:R.string.auth_saved_locked);
        if(!open || !resumed) return;
        if(deleting) { progress.setVisibility(View.VISIBLE); status.setText(deletingMessage); return; }
        progress.setVisibility(View.VISIBLE); long expected=app.sessionGeneration();
        String query=search.getText().toString().trim().toLowerCase(Locale.ROOT);
        loader.load(new PasskeyListLoader.Listener() {
            private boolean current() { return resumed && app.vaultOpen() && expected==app.sessionGeneration(); }
            @Override public void loaded(List<PasskeyListLoader.Row> passkeys) {
                if(!current()) return;
                progress.setVisibility(View.GONE); rows.removeAllViews();
                for(PasskeyListLoader.Row key:passkeys) if((key.website+" "+key.account).toLowerCase(Locale.ROOT).contains(query)) {
                    passkeyRow(key,expected);
                }
                List<HmacProfile> hmac=VaultSession.profiles();
                for(HmacProfile key:hmac) if(key.getLabel().toLowerCase(Locale.ROOT).contains(query)) {
                    hmacRow(key,expected);
                }
                if(rows.getChildCount()==0) {
                    TextView empty=VaultUi.text(SavedKeysActivity.this,getString(passkeys.isEmpty() && hmac.isEmpty()?R.string.auth_saved_empty:R.string.vault_no_matches),16);
                    empty.setGravity(Gravity.CENTER); empty.setPadding(VaultUi.dp(SavedKeysActivity.this,16),VaultUi.dp(SavedKeysActivity.this,40),VaultUi.dp(SavedKeysActivity.this,16),VaultUi.dp(SavedKeysActivity.this,24)); rows.addView(empty);
                }
            }
            @Override public void failed() { if(current()) { progress.setVisibility(View.GONE); status.setText(R.string.vault_read_failed); } }
        });
    }
    private void hmacRow(HmacProfile key,long expected) {
        Runnable details=()->startActivity(new Intent(this,KeyManagerActivity.class).putExtra(VaultUi.PROFILE,key.getId()));
        keyRow(key.getLabel(),getString(R.string.auth_saved_hmac),"","K",expected,details,view->{
            popup=new PopupMenu(this,view);
            popup.getMenu().add(0,0,0,R.string.auth_saved_details);
            popup.getMenu().add(0,1,1,R.string.hmac_delete);
            popup.setOnMenuItemClickListener(item->{
                if(!current(expected)) return true;
                if(item.getItemId()==0) details.run(); else confirmDeleteHmac(key,expected);
                return true;
            });
            popup.show();
        });
    }
    private void passkeyRow(PasskeyListLoader.Row key,long expected) {
        String metadata=getString(key.deviceBound?R.string.auth_saved_device_bound:R.string.auth_saved_backupable)
                +" · "+PasskeyDates.describe(this,key.createdAt,key.lastUsedAt);
        keyRow(key.website,key.account,metadata,initial(key.website),expected,()->showPasskey(key),view->{
            popup=new PopupMenu(this,view);
            popup.getMenu().add(0,0,0,R.string.auth_saved_details);
            popup.getMenu().add(0,1,1,R.string.home_computer_action);
            popup.getMenu().add(0,2,2,R.string.saved_delete);
            popup.setOnMenuItemClickListener(item->{
                if(!current(expected)) return true;
                if(item.getItemId()==0) showPasskey(key);
                else if(item.getItemId()==1) VaultUi.open(this,PasskeyActivity.class,VaultUi.CONNECT);
                else confirmDelete(key);
                return true;
            });
            popup.show();
        });
    }
    private boolean current(long expected) {
        YkDroidApplication app=VaultUi.app(this);
        return resumed && !deleting && app.vaultOpen() && app.sessionGeneration()==expected;
    }
    private interface RowMenu { void show(View anchor); }
    private void keyRow(String name,String secondary,String dates,String initial,long expected,Runnable action,RowMenu menu) {
        LinearLayout row=new LinearLayout(this); row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(0,VaultUi.dp(this,12),0,VaultUi.dp(this,12));
        TypedValue background=new TypedValue(); getTheme().resolveAttribute(android.R.attr.selectableItemBackground,background,true);
        row.setBackgroundResource(background.resourceId);
        TextView badge=VaultUi.text(this,initial,20); badge.setGravity(Gravity.CENTER); badge.setTextColor(Color.parseColor("#4F378B"));
        badge.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        GradientDrawable circle=new GradientDrawable(); circle.setShape(GradientDrawable.OVAL); circle.setColor(Color.parseColor("#EADDFF")); badge.setBackground(circle);
        LinearLayout.LayoutParams badgeParams=new LinearLayout.LayoutParams(VaultUi.dp(this,44),VaultUi.dp(this,44)); badgeParams.rightMargin=VaultUi.dp(this,16); row.addView(badge,badgeParams);
        LinearLayout copy=VaultUi.column(this);
        TextView title=VaultUi.text(this,name,16); title.setTypeface(null,Typeface.BOLD); title.setSingleLine(true); title.setEllipsize(TextUtils.TruncateAt.END); copy.addView(title);
        if(!secondary.isEmpty()) {
            TextView account=VaultUi.text(this,secondary,14); account.setTextColor(Color.parseColor("#49454F")); account.setPadding(0,VaultUi.dp(this,2),0,0); copy.addView(account);
        }
        if(!dates.isEmpty()) {
            TextView metadata=VaultUi.text(this,dates,12); metadata.setTextColor(Color.parseColor("#49454F")); metadata.setPadding(0,VaultUi.dp(this,4),0,0); copy.addView(metadata);
        }
        row.addView(copy,new LinearLayout.LayoutParams(0,-2,1));
        if(menu!=null) {
            Button more=new Button(this,null,android.R.attr.borderlessButtonStyle); more.setText("⋮"); more.setTextSize(24); more.setTextColor(Color.parseColor("#49454F"));
            more.setMinWidth(0); more.setMinimumWidth(0); more.setPadding(0,0,0,0); more.setContentDescription(getString(R.string.auth_saved_actions,name));
            more.setOnClickListener(view->{ if(current(expected)) menu.show(view); }); row.addView(more,new LinearLayout.LayoutParams(VaultUi.dp(this,48),VaultUi.dp(this,48)));
        }
        row.setOnClickListener(view->{ if(current(expected)) action.run(); }); row.setFocusable(true); row.setContentDescription(name+". "+secondary+". "+dates);
        rows.addView(row,new LinearLayout.LayoutParams(-1,-2));
        View divider=new View(this); divider.setBackgroundColor(Color.parseColor("#E7E0EC"));
        LinearLayout.LayoutParams dividerParams=new LinearLayout.LayoutParams(-1,VaultUi.dp(this,1)); dividerParams.leftMargin=VaultUi.dp(this,60); rows.addView(divider,dividerParams);
    }
    private String initial(String name) {
        String source=name.startsWith("www.")?name.substring(4):name;
        return source.isEmpty()?"K":source.substring(0,source.offsetByCodePoints(0,1)).toUpperCase(Locale.ROOT);
    }
    private void showPasskey(PasskeyListLoader.Row key) {
        if(!resumed || !VaultUi.app(this).vaultOpen()) return;
        dialog=new AlertDialog.Builder(this).setTitle(key.website).setMessage(getString(R.string.auth_saved_account,key.account)+"\n\n"+
                getString(key.deviceBound?R.string.auth_saved_device_bound_help:R.string.auth_saved_backupable_help)+"\n\n"+
                PasskeyDates.describe(this,key.createdAt,key.lastUsedAt)+"\n\n"+getString(R.string.auth_saved_full_id,encodedId(key)))
                .setPositiveButton(R.string.auth_saved_connect,(d,which)->VaultUi.open(this,PasskeyActivity.class,VaultUi.CONNECT))
                .setNeutralButton(R.string.auth_saved_delete,(d,which)->confirmDelete(key))
                .setNegativeButton(R.string.auth_saved_close,null).show();
        dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
    }
    private String encodedId(PasskeyListLoader.Row key) {
        return android.util.Base64.encodeToString(key.credentialId,android.util.Base64.URL_SAFE|android.util.Base64.NO_WRAP|android.util.Base64.NO_PADDING);
    }
    private String shortId(PasskeyListLoader.Row key) {
        String id=encodedId(key); return id.substring(0,Math.min(16,id.length()));
    }
    private void confirmDelete(PasskeyListLoader.Row key) {
        if(deleting || !resumed || !VaultUi.app(this).vaultOpen()) return;
        dialog=new AlertDialog.Builder(this).setTitle(R.string.saved_delete_title)
                .setMessage(getString(R.string.saved_delete_confirm,key.website,key.account,shortId(key)))
                .setNegativeButton(android.R.string.cancel,null)
                .setPositiveButton(R.string.saved_delete,(d,which)->delete(key)).show();
        dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
    }
    private void delete(PasskeyListLoader.Row key) {
        runDelete(R.string.saved_deleting,R.string.saved_deleted,R.string.saved_delete_failed,
                check->VaultUi.app(this).passkeys().delete(key.credentialId,check::check));
    }
    private void confirmDeleteHmac(HmacProfile key,long expected) {
        if(!current(expected)) return;
        final long profileGeneration=VaultSession.generation();
        final String id=key.getId();
        dialog=new AlertDialog.Builder(this).setTitle(R.string.hmac_delete_title)
                .setMessage(getString(R.string.hmac_delete_confirm,key.getLabel(),key.getSlot()))
                .setNegativeButton(android.R.string.cancel,null)
                .setPositiveButton(R.string.hmac_delete,(d,which)->{
                    if(!current(expected)) return;
                    runDelete(R.string.hmac_deleting,R.string.hmac_deleted,R.string.hmac_delete_failed,check->{
                        boolean removed=HmacKeyDeletion.delete(id,profileGeneration,hmacStore::saveEncrypted,check);
                        if(removed) VaultUi.app(this).recoveryUnlocked(VaultSession.generation());
                        return removed;
                    });
                }).show();
        dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
    }
    private interface DeleteWork { boolean run(HmacKeyDeletion.CommitCheck check) throws IOException; }
    private void runDelete(int pendingMessage,int successMessage,int failureMessage,DeleteWork work) {
        YkDroidApplication app=VaultUi.app(this);
        if(deleting || !resumed || !app.vaultOpen()) return;
        long expected=app.sessionGeneration(), request=++deleteRequest;
        deletingMessage=pendingMessage; deleting=true; render();
        app.vaultWorker().execute(()->{
            boolean success=false;
            try {
                success=work.run(()->{
                    if(!resumed || request!=deleteRequest || !app.vaultOpen() || expected!=app.sessionGeneration())
                        throw new IOException("Deletion cancelled because the vault session changed.");
                });
            } catch(IOException | RuntimeException ignored) { }
            final boolean completed=success;
            runOnUiThread(()->{
                if(!resumed || request!=deleteRequest || expected!=app.sessionGeneration()) return;
                deleting=false; render(); status.setText(completed?successMessage:failureMessage);
            });
        });
    }
    @Override public void onBackPressed() { VaultUi.backToHome(this); }
    @Override protected void onResume() { super.onResume(); resumed=true; render(); }
    @Override protected void onStop() { resumed=false; deleteRequest++; deleting=false; loader.cancel(); rows.removeAllViews(); if(dialog!=null) dialog.dismiss(); if(popup!=null) popup.dismiss(); super.onStop(); }
    @Override public void onVaultLocked() { deleteRequest++; deleting=false; if(dialog!=null) dialog.dismiss(); if(popup!=null) popup.dismiss(); render(); }
    @Override protected void onDestroy() { loader.cancel(); VaultUi.app(this).unlisten(this); super.onDestroy(); }
    @Override public void onUserInteraction() { super.onUserInteraction(); VaultUi.app(this).userActivity(); }
}
