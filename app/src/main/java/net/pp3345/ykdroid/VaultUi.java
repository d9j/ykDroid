package net.pp3345.ykdroid;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.Dialog;
import android.app.Application;
import android.content.Intent;
import android.graphics.Color;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.content.res.ColorStateList;
import android.os.Build;
import android.os.Bundle;
import android.text.Editable;
import android.text.TextWatcher;
import android.text.SpannableString;
import android.text.Spanned;
import android.text.style.AbsoluteSizeSpan;
import android.text.style.ForegroundColorSpan;
import android.view.Gravity;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.ImageButton;
import android.widget.ImageView;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.PopupMenu;
import android.widget.ScrollView;
import android.widget.TextView;

/** Shared navigation and typography for the vault screens. */
final class VaultUi {
    static final String ACTION="vault_action", PROFILE="selected_profile";
    static final String CONNECT="connect", CREATE="create", EXPORT="export", IMPORT="import", SCAN="scan";
    static final int ACCENT=Color.rgb(103,80,164), INK=Color.rgb(29,27,32), MUTED=Color.rgb(98,93,105), SURFACE=Color.rgb(255,251,254);
    private VaultUi() { }
    static YkDroidApplication app(Activity activity) { return (YkDroidApplication) activity.getApplication(); }
    static int dp(Activity activity, int value) { return Math.round(value * activity.getResources().getDisplayMetrics().density); }
    static LinearLayout column(Activity activity) {
        LinearLayout result = new LinearLayout(activity); result.setOrientation(LinearLayout.VERTICAL);
        return result;
    }
    static TextView text(Activity activity, String value, int size) {
        TextView result = new TextView(activity); result.setText(value); result.setTextSize(size);
        result.setTextColor(INK); return result;
    }
    static void attach(Activity activity, View content, String title, int selected, Runnable more) {
        LinearLayout root = column(activity); root.setBackgroundColor(SURFACE);
        LinearLayout toolbar = new LinearLayout(activity); toolbar.setGravity(Gravity.CENTER_VERTICAL);
        toolbar.setPadding(dp(activity,8),dp(activity,4),dp(activity,8),dp(activity,4));
        ImageButton leading=iconButton(activity,selected==0?R.drawable.vault_ic_menu:R.drawable.vault_ic_back,
                selected==0?R.string.auth_navigation:R.string.back_to_previous);
        leading.setOnClickListener(view->{
            if(selected==0) showNavigation(activity,selected);
            else if(selected>0) backToHome(activity);
            else activity.finish();
        });
        toolbar.addView(leading,new LinearLayout.LayoutParams(dp(activity,48),dp(activity,56)));
        TextView heading = text(activity,title,24);
        heading.setPadding(dp(activity,12),0,0,0);
        heading.setMinHeight(dp(activity,56)); toolbar.addView(heading,new LinearLayout.LayoutParams(0,-2,1));
        heading.setGravity(Gravity.CENTER_VERTICAL);
        if(selected>0) {
            ImageButton navigation=iconButton(activity,R.drawable.vault_ic_menu,R.string.auth_navigation);
            navigation.setOnClickListener(view->showNavigation(activity,selected));
            toolbar.addView(navigation,new LinearLayout.LayoutParams(dp(activity,48),dp(activity,56)));
        }
        if (more != null) {
            ImageButton menu = iconButton(activity,R.drawable.vault_ic_more,R.string.vault_menu);
            menu.setTag("vault_more");
            menu.setOnClickListener(view -> more.run()); toolbar.addView(menu,new LinearLayout.LayoutParams(dp(activity,56),dp(activity,56)));
        }
        root.addView(toolbar);
        root.addView(content,new LinearLayout.LayoutParams(-1,0,1));
        activity.setContentView(root);
        if(Build.VERSION.SDK_INT>=23) activity.getWindow().getDecorView().setSystemUiVisibility(View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR);
        if(Build.VERSION.SDK_INT>=26) activity.getWindow().getDecorView().setSystemUiVisibility(activity.getWindow().getDecorView().getSystemUiVisibility()|View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR);
    }
    static ImageButton iconButton(Activity activity,int icon,int label) {
        ImageButton button=new ImageButton(activity); button.setImageResource(icon);
        button.setImageTintList(ColorStateList.valueOf(INK)); button.setContentDescription(activity.getString(label));
        android.util.TypedValue background=new android.util.TypedValue();
        activity.getTheme().resolveAttribute(android.R.attr.selectableItemBackgroundBorderless,background,true);
        button.setBackgroundResource(background.resourceId); button.setPadding(dp(activity,12),dp(activity,12),dp(activity,12),dp(activity,12));
        return button;
    }
    private static void showNavigation(Activity activity,int selected) {
        Dialog drawer=new Dialog(activity); drawer.requestWindowFeature(Window.FEATURE_NO_TITLE); drawer.setOwnerActivity(activity);
        LinearLayout panel=column(activity); panel.setPadding(dp(activity,16),dp(activity,24),dp(activity,16),dp(activity,16));
        panel.setBackgroundColor(SURFACE);
        TextView brand=text(activity,"ykDroid",25); brand.setPadding(dp(activity,16),0,0,dp(activity,24)); panel.addView(brand);
        TextView phone=text(activity,activity.getString(R.string.auth_this_phone),14); phone.setTextColor(MUTED);
        phone.setPadding(dp(activity,16),0,0,dp(activity,16)); panel.addView(phone);
        int[] labels={R.string.nav_use_key,R.string.nav_saved_keys,R.string.storage_title};
        int[] icons={R.drawable.vault_ic_home,R.drawable.vault_ic_key,R.drawable.vault_ic_backup};
        Class<?>[] targets={HomeActivity.class,SavedKeysActivity.class,BackupCenterActivity.class};
        int[] indexes={0,1,3};
        for(int i=0;i<labels.length;i++) {
            final int item=i;
            Button row=new Button(activity); row.setAllCaps(false); row.setText(labels[i]); row.setTextSize(16);
            row.setGravity(Gravity.START|Gravity.CENTER_VERTICAL); row.setPadding(dp(activity,16),0,dp(activity,16),0);
            android.graphics.drawable.Drawable icon=activity.getDrawable(icons[i]); icon.setTint(indexes[i]==selected?ACCENT:INK);
            icon.setBounds(0,0,dp(activity,24),dp(activity,24)); row.setCompoundDrawables(icon,null,null,null); row.setCompoundDrawablePadding(dp(activity,20));
            row.setTextColor(INK); row.setBackground(rounded(activity,indexes[i]==selected?Color.rgb(234,221,255):SURFACE,28));
            row.setSelected(indexes[i]==selected);
            row.setOnClickListener(view->{
                drawer.dismiss();
                if(indexes[item]==selected) return;
                if(indexes[item]==0) backToHome(activity);
                else {
                    activity.startActivity(new Intent(activity,targets[item])
                            .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP|Intent.FLAG_ACTIVITY_SINGLE_TOP));
                    if(selected>0) activity.finish();
                }
            });
            row.setMinHeight(dp(activity,56)); row.setMinimumHeight(dp(activity,56)); row.setPadding(dp(activity,16),dp(activity,12),dp(activity,16),dp(activity,12));
            LinearLayout.LayoutParams params=new LinearLayout.LayoutParams(-1,-2); params.bottomMargin=dp(activity,8); panel.addView(row,params);
        }
        ScrollView scroller=new ScrollView(activity); scroller.setFillViewport(true); scroller.addView(panel);
        drawer.setContentView(scroller); Window window=drawer.getWindow();
        if(window==null) return;
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE|WindowManager.LayoutParams.FLAG_DIM_BEHIND);
        window.setBackgroundDrawableResource(android.R.color.transparent); window.setGravity(Gravity.START|Gravity.TOP);
        Application.ActivityLifecycleCallbacks lifecycle=new Application.ActivityLifecycleCallbacks() {
            public void onActivityCreated(Activity a,Bundle b) { } public void onActivityStarted(Activity a) { }
            public void onActivityResumed(Activity a) { } public void onActivityPaused(Activity a) { }
            public void onActivityStopped(Activity a) { if(a==activity) drawer.dismiss(); }
            public void onActivitySaveInstanceState(Activity a,Bundle b) { }
            public void onActivityDestroyed(Activity a) { if(a==activity) drawer.dismiss(); }
        };
        drawer.setOnDismissListener(ignored->activity.getApplication().unregisterActivityLifecycleCallbacks(lifecycle));
        activity.getApplication().registerActivityLifecycleCallbacks(lifecycle);
        drawer.show(); window.setLayout(Math.min(dp(activity,320),activity.getResources().getDisplayMetrics().widthPixels-dp(activity,48)),WindowManager.LayoutParams.MATCH_PARENT);
    }
    static void showOverflow(Activity activity,String[] labels,Runnable[] actions) {
        View anchor=activity.getWindow().getDecorView().findViewWithTag("vault_more");
        if(anchor==null) { new AlertDialog.Builder(activity).setItems(labels,(d,index)->actions[index].run()).show(); return; }
        PopupMenu menu=new PopupMenu(activity,anchor);
        for(int i=0;i<labels.length;i++) menu.getMenu().add(0,i,i,labels[i]);
        menu.setOnMenuItemClickListener(item->{ actions[item.getItemId()].run(); return true; }); menu.show();
    }
    static GradientDrawable rounded(Activity activity,int color,int radius) {
        GradientDrawable shape=new GradientDrawable(); shape.setColor(color); shape.setCornerRadius(dp(activity,radius)); return shape;
    }
    static void primary(Button button) { styleAction(button,true); }
    static void secondary(Button button) { styleAction(button,false); }
    private static void styleAction(Button button,boolean filled) {
        Activity activity=(Activity)button.getContext();
        GradientDrawable shape=rounded(activity,filled?ACCENT:SURFACE,24);
        int[][] states={new int[]{android.R.attr.state_enabled},new int[]{}};
        shape.setColor(new ColorStateList(states,new int[]{filled?ACCENT:SURFACE,filled?Color.rgb(230,224,233):SURFACE}));
        if(!filled) shape.setStroke(dp(activity,1),Color.rgb(121,116,126));
        button.setBackground(new RippleDrawable(ColorStateList.valueOf(filled?0x30FFFFFF:0x206750A4),shape,null));
        button.setTextColor(new ColorStateList(states,new int[]{filled?Color.WHITE:ACCENT,MUTED})); button.setAllCaps(false); button.setTextSize(14);
        button.setMinHeight(dp(activity,48)); button.setMinimumHeight(dp(activity,48)); button.setElevation(0);
        button.setPadding(dp(activity,20),dp(activity,10),dp(activity,20),dp(activity,10));
    }
    static void section(Activity activity,LinearLayout parent,int label) {
        TextView heading=text(activity,activity.getString(label),14); heading.setTextColor(ACCENT);
        heading.setPadding(dp(activity,4),dp(activity,24),0,dp(activity,8)); parent.addView(heading);
    }
    static Button settingRow(Activity activity,LinearLayout parent,int title,String subtitle,Runnable run) {
        Button row=new SettingButton(activity); row.setAllCaps(false); row.setTextSize(16);
        row.setTextColor(new ColorStateList(new int[][]{new int[]{android.R.attr.state_enabled},new int[]{}},new int[]{INK,MUTED}));
        row.setGravity(Gravity.START|Gravity.CENTER_VERTICAL); settingText(activity,row,title,subtitle);
        row.setPadding(dp(activity,16),dp(activity,14),dp(activity,16),dp(activity,14)); row.setMinHeight(dp(activity,72));
        row.setBackgroundResource(android.R.drawable.list_selector_background);
        android.graphics.drawable.Drawable arrow=activity.getDrawable(R.drawable.vault_ic_arrow); arrow.setTint(MUTED);
        arrow.setBounds(0,0,dp(activity,20),dp(activity,20)); row.setCompoundDrawables(null,null,arrow,null); row.setCompoundDrawablePadding(dp(activity,16));
        row.setOnClickListener(view->run.run()); parent.addView(row,new LinearLayout.LayoutParams(-1,-2)); return row;
    }
    static void settingText(Activity activity,Button row,int title,String subtitle) {
        row.setText(subtitle.isEmpty()?activity.getString(title):activity.getString(R.string.auth_row_summary,activity.getString(title),subtitle));
    }
    private static final class SettingButton extends Button {
        SettingButton(Activity activity) { super(activity); setLineSpacing(dp(activity,3),1); }
        @Override public void setText(CharSequence value,BufferType type) {
            if(value==null) { super.setText(null,type); return; }
            SpannableString styled=new SpannableString(value);
            int separator=value.toString().indexOf('\n');
            if(separator>=0 && separator+1<value.length()) {
                styled.setSpan(new AbsoluteSizeSpan(14,true),separator+1,value.length(),Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
                styled.setSpan(new ForegroundColorSpan(MUTED),separator+1,value.length(),Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
            }
            super.setText(styled,type);
        }
    }
    static void open(Activity activity,Class<?> target,String action) {
        activity.startActivity(new Intent(activity,target).putExtra(ACTION,action));
    }
    static void backToHome(Activity activity) {
        activity.startActivity(new Intent(activity,HomeActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP|Intent.FLAG_ACTIVITY_SINGLE_TOP));
        activity.finish();
    }
    static Button action(Activity activity,LinearLayout parent,int label,Runnable run) {
        Button button=new Button(activity); button.setText(label); button.setAllCaps(false);
        primary(button); button.setOnClickListener(view->run.run());
        LinearLayout.LayoutParams params=new LinearLayout.LayoutParams(-1,-2); params.topMargin=dp(activity,8); params.bottomMargin=dp(activity,8);
        parent.addView(button,params); return button;
    }
    static LinearLayout card(Activity activity,LinearLayout parent,int title,int description) {
        LinearLayout card=column(activity); int padding=dp(activity,18); card.setPadding(padding,padding,padding,padding);
        card.setBackgroundResource(R.drawable.profile_card);
        TextView heading=text(activity,activity.getString(title),20); heading.setTypeface(null,android.graphics.Typeface.BOLD); card.addView(heading);
        TextView help=text(activity,activity.getString(description),15); help.setPadding(0,dp(activity,8),0,dp(activity,12)); card.addView(help);
        LinearLayout.LayoutParams params=new LinearLayout.LayoutParams(-1,-2); params.bottomMargin=dp(activity,16); parent.addView(card,params);
        return card;
    }
    static String timeoutLabel(Activity activity) {
        String[] labels=activity.getResources().getStringArray(R.array.vault_timeouts);
        long duration=app(activity).timeoutDuration();
        for(int i=0;i<VaultTimeout.DURATIONS.length;i++) if(VaultTimeout.DURATIONS[i]==duration) return labels[i];
        return labels[labels.length-1];
    }
    static void chooseTimeout(Activity activity, Runnable changed) {
        long duration=app(activity).timeoutDuration(); int checked=0;
        for(int i=0;i<VaultTimeout.DURATIONS.length;i++) if(VaultTimeout.DURATIONS[i]==duration) checked=i;
        new AlertDialog.Builder(activity).setTitle(R.string.vault_timeout_title)
            .setSingleChoiceItems(R.array.vault_timeouts,checked,(dialog,index)->{
                app(activity).setTimeoutDuration(VaultTimeout.DURATIONS[index]); changed.run(); dialog.dismiss();
            }).setNegativeButton(android.R.string.cancel,null).show();
    }
    static void search(EditText field, Runnable changed) {
        field.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s,int start,int count,int after) { }
            @Override public void onTextChanged(CharSequence s,int start,int before,int count) {
                ((YkDroidApplication)field.getContext().getApplicationContext()).userActivity(); changed.run();
            }
            @Override public void afterTextChanged(Editable value) { }
        });
    }
    static void trackInput(EditText field) { search(field, () -> { }); }
}
