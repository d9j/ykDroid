package net.pp3345.ykdroid;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.view.WindowManager;
import android.widget.LinearLayout;
import android.widget.ScrollView;

public final class VaultSettingsActivity extends Activity {
    @Override protected void onCreate(Bundle state) {
        super.onCreate(state); getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        LinearLayout content=VaultUi.column(this); int padding=VaultUi.dp(this,20);
        content.setPadding(padding,0,padding,padding);
        VaultUi.section(this,content,R.string.additional_tools);
        VaultUi.settingRow(this,content,R.string.auth_settings_physical_keys,getString(R.string.auth_settings_physical_keys_help),
                ()->startActivity(new Intent(this,KeyManagerActivity.class)));
        VaultUi.settingRow(this,content,R.string.home_keepass_action,getString(R.string.auth_settings_keepass_help),
                ()->new android.app.AlertDialog.Builder(this).setTitle(R.string.home_keepass_title).setMessage(R.string.home_keepass_steps)
                        .setPositiveButton(android.R.string.ok,null).show());
        ScrollView scroll=new ScrollView(this); scroll.addView(content);
        VaultUi.attach(this,scroll,getString(R.string.nav_settings),2,null);
    }
    @Override public void onBackPressed() { VaultUi.backToHome(this); }
    @Override public void onUserInteraction() { super.onUserInteraction(); VaultUi.app(this).userActivity(); }
}
