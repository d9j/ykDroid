package net.pp3345.ykdroid;

import android.app.Activity;
import android.content.Intent;
import android.os.Build;
import android.os.Bundle;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.ImageView;
import android.view.Gravity;
import android.content.res.ColorStateList;
import android.graphics.Color;

/** Phone security-key use, key creation, and saved-key inventory. */
public final class HomeActivity extends Activity {
    @Override protected void onCreate(Bundle state) {
        super.onCreate(state); getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        LinearLayout content=VaultUi.column(this); int padding=VaultUi.dp(this,20); content.setPadding(padding,padding,padding,padding);
        LinearLayout phone=VaultUi.column(this); phone.setGravity(Gravity.CENTER_HORIZONTAL); phone.setPadding(padding,padding,padding,padding);
        phone.setBackgroundResource(R.drawable.profile_card); content.addView(phone,new LinearLayout.LayoutParams(-1,-2));
        ImageView image=new ImageView(this); image.setImageResource(R.drawable.vault_ic_phone);
        image.setImageTintList(ColorStateList.valueOf(VaultUi.ACCENT)); image.setPadding(padding,padding,padding,padding);
        image.setBackground(VaultUi.rounded(this,Color.rgb(234,221,255),48)); image.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        phone.addView(image,new LinearLayout.LayoutParams(VaultUi.dp(this,96),VaultUi.dp(this,96)));
        TextView title=VaultUi.text(this,getString(R.string.auth_this_phone),24); title.setPadding(0,padding,0,VaultUi.dp(this,4)); phone.addView(title);
        TextView model=VaultUi.text(this,Build.MODEL.replace('_',' '),14); model.setTextColor(VaultUi.MUTED); phone.addView(model);
        TextView description=VaultUi.text(this,getString(R.string.auth_phone_description),14); description.setTextColor(VaultUi.MUTED); phone.addView(description);
        Button use=VaultUi.action(this,content,R.string.home_use_key,()->EmulateKeySheet.show(this));
        android.graphics.drawable.Drawable useIcon=getDrawable(R.drawable.vault_ic_key); useIcon.setTint(Color.WHITE);
        useIcon.setBounds(0,0,VaultUi.dp(this,24),VaultUi.dp(this,24)); use.setCompoundDrawables(useIcon,null,null,null);
        TextView useHelp=VaultUi.text(this,getString(R.string.home_use_key_help),14);
        useHelp.setTextColor(VaultUi.MUTED); useHelp.setPadding(VaultUi.dp(this,4),VaultUi.dp(this,4),VaultUi.dp(this,4),VaultUi.dp(this,8));
        content.addView(useHelp);
        Button add=VaultUi.action(this,content,R.string.add_key_action,()->AddKeySheet.show(this));
        VaultUi.secondary(add);
        android.graphics.drawable.Drawable icon=getDrawable(R.drawable.vault_ic_add); icon.setTint(VaultUi.ACCENT);
        icon.setBounds(0,0,VaultUi.dp(this,24),VaultUi.dp(this,24)); add.setCompoundDrawables(icon,null,null,null);
        TextView addHelp=VaultUi.text(this,getString(R.string.add_key_help),14); addHelp.setTextColor(VaultUi.MUTED);
        addHelp.setPadding(VaultUi.dp(this,4),VaultUi.dp(this,4),VaultUi.dp(this,4),VaultUi.dp(this,8)); content.addView(addHelp);
        VaultUi.section(this,content,R.string.auth_applications);
        VaultUi.settingRow(this,content,R.string.nav_saved_keys,getString(R.string.auth_passkeys_help),()->{
            startActivity(new Intent(this,SavedKeysActivity.class));
        });
        ScrollView scroll=new ScrollView(this); scroll.addView(content);
        VaultUi.attach(this,scroll,getString(R.string.nav_use_key),0,null);
    }
    @Override public void onUserInteraction() { super.onUserInteraction(); VaultUi.app(this).userActivity(); }
}
