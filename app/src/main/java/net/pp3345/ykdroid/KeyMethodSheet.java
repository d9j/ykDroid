package net.pp3345.ykdroid;

import android.app.Activity;
import android.app.Application;
import android.app.Dialog;
import android.graphics.Color;
import android.graphics.Rect;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.os.Bundle;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.VelocityTracker;
import android.view.View;
import android.view.ViewConfiguration;
import android.view.Window;
import android.view.WindowManager;
import android.view.animation.DecelerateInterpolator;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/** Shared presentation, dismissal gestures and session checks for key method choosers. */
final class KeyMethodSheet {
    private KeyMethodSheet() { }

    static final class Method {
        final int title, description, icon;
        final boolean available;
        final Runnable action;

        Method(int title, int description, int icon, boolean available, Runnable action) {
            this.title = title;
            this.description = description;
            this.icon = icon;
            this.available = available;
            this.action = action;
        }
    }

    static Dialog show(Activity activity, int title, int description, Method... methods) {
        Dialog dialog = new Dialog(activity);
        LinearLayout content = content(activity, dialog, title);
        help(activity, content, description);
        for (Method choice : methods) {
            method(activity, content, dialog, choice.title, choice.description, choice.icon,
                    choice.available, choice.action);
        }
        return present(activity, dialog, content);
    }

    private static LinearLayout content(Activity activity, Dialog dialog, int title) {
        dialog.requestWindowFeature(Window.FEATURE_NO_TITLE);
        dialog.setOwnerActivity(activity);
        dialog.setCancelable(true);
        dialog.setCanceledOnTouchOutside(true);
        LinearLayout content = VaultUi.column(activity);
        int padding = VaultUi.dp(activity, 20);
        content.setPadding(padding, VaultUi.dp(activity, 12), padding, padding);
        View handle = new View(activity);
        handle.setBackground(VaultUi.rounded(activity, Color.rgb(202, 196, 208), 2));
        LinearLayout.LayoutParams handleParams = new LinearLayout.LayoutParams(VaultUi.dp(activity, 36), VaultUi.dp(activity, 4));
        handleParams.gravity = Gravity.CENTER_HORIZONTAL;
        handleParams.bottomMargin = VaultUi.dp(activity, 8);
        content.addView(handle, handleParams);
        LinearLayout header = new LinearLayout(activity);
        header.setGravity(Gravity.CENTER_VERTICAL);
        TextView heading = VaultUi.text(activity, activity.getString(title), 24);
        heading.setPadding(VaultUi.dp(activity, 4), VaultUi.dp(activity, 8), VaultUi.dp(activity, 12), VaultUi.dp(activity, 8));
        header.addView(heading, new LinearLayout.LayoutParams(0, -2, 1));
        Button close = new Button(activity);
        close.setAllCaps(false);
        close.setText("\u00d7");
        close.setTextSize(28);
        close.setTextColor(VaultUi.INK);
        close.setContentDescription(activity.getString(R.string.add_key_close));
        close.setPadding(0, 0, 0, 0);
        close.setMinimumWidth(0);
        close.setMinWidth(0);
        close.setBackgroundResource(android.R.drawable.list_selector_background);
        close.setOnClickListener(view -> dialog.dismiss());
        header.addView(close, new LinearLayout.LayoutParams(VaultUi.dp(activity, 48), VaultUi.dp(activity, 48)));
        content.addView(header);
        return content;
    }

    private static void help(Activity activity, LinearLayout parent, int message) {
        TextView help = VaultUi.text(activity, activity.getString(message), 14);
        help.setTextColor(VaultUi.MUTED);
        help.setPadding(VaultUi.dp(activity, 4), VaultUi.dp(activity, 8), VaultUi.dp(activity, 4), VaultUi.dp(activity, 12));
        help.setLineSpacing(VaultUi.dp(activity, 3), 1);
        parent.addView(help);
    }

    private static void method(Activity activity, LinearLayout parent, Dialog dialog, int title,
            int description, int icon, boolean available, Runnable action) {
        Button row = VaultUi.settingRow(activity, parent, title, activity.getString(description), () -> {
            if (!available || action == null || !sessionAvailable(activity, dialog)) return;
            dialog.dismiss();
            VaultUi.app(activity).userActivity();
            if (!VaultUi.app(activity).vaultOpen()) return;
            action.run();
        });
        Drawable symbol = activity.getDrawable(icon);
        symbol.setTint(available ? VaultUi.ACCENT : VaultUi.MUTED);
        symbol.setBounds(0, 0, VaultUi.dp(activity, 24), VaultUi.dp(activity, 24));
        Drawable trailing = row.getCompoundDrawables()[2];
        row.setCompoundDrawables(symbol, null, trailing, null);
        row.setCompoundDrawablePadding(VaultUi.dp(activity, 16));
        row.setEnabled(available);
    }

    private static Dialog present(Activity activity, Dialog dialog, LinearLayout content) {
        if (!sessionAvailable(activity, dialog)) return dialog;
        CappedScrollView scroll = new CappedScrollView(activity, dialog, content.getChildAt(1));
        scroll.addView(content);
        GradientDrawable background = new GradientDrawable();
        background.setColor(VaultUi.SURFACE);
        float radius = VaultUi.dp(activity, 24);
        background.setCornerRadii(new float[]{radius, radius, radius, radius, 0, 0, 0, 0});
        scroll.setBackground(background);
        dialog.setContentView(scroll);
        Window window = dialog.getWindow();
        if (window == null || activity.isFinishing() || activity.isDestroyed()) return dialog;
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE | WindowManager.LayoutParams.FLAG_DIM_BEHIND);
        window.setBackgroundDrawableResource(android.R.color.transparent);
        window.setGravity(Gravity.BOTTOM);
        window.setDimAmount(0.45f);
        window.setNavigationBarColor(VaultUi.SURFACE);
        if (Build.VERSION.SDK_INT >= 26) {
            window.getDecorView().setSystemUiVisibility(View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR);
        }
        Application.ActivityLifecycleCallbacks lifecycle = new Application.ActivityLifecycleCallbacks() {
            public void onActivityCreated(Activity owner, Bundle state) { }
            public void onActivityStarted(Activity owner) { }
            public void onActivityResumed(Activity owner) { }
            public void onActivityPaused(Activity owner) { }
            public void onActivityStopped(Activity owner) { if (owner == activity) dialog.dismiss(); }
            public void onActivitySaveInstanceState(Activity owner, Bundle state) { }
            public void onActivityDestroyed(Activity owner) { if (owner == activity) dialog.dismiss(); }
        };
        YkDroidApplication app = VaultUi.app(activity);
        YkDroidApplication.LockListener lock = dialog::dismiss;
        dialog.setOnDismissListener(ignored -> {
            activity.getApplication().unregisterActivityLifecycleCallbacks(lifecycle);
            app.unlisten(lock);
        });
        activity.getApplication().registerActivityLifecycleCallbacks(lifecycle);
        app.listen(lock);
        dialog.show();
        window.setLayout(WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.WRAP_CONTENT);
        return dialog;
    }

    private static boolean sessionAvailable(Activity activity, Dialog dialog) {
        YkDroidApplication app = VaultUi.app(activity);
        app.checkExpiry();
        if (activity.isFinishing() || activity.isDestroyed() || !app.vaultOpen()) {
            dialog.dismiss();
            return false;
        }
        return true;
    }

    /** Scroll long content normally, or drag the sheet down from its header/content at the top. */
    private static final class CappedScrollView extends ScrollView {
        private final Activity owner;
        private final Dialog dialog;
        private final View header;
        private final Rect visible = new Rect();
        private final int touchSlop, minimumFling, maximumFling;
        private VelocityTracker velocity;
        private float startX, startY;
        private int pointer = MotionEvent.INVALID_POINTER_ID;
        private boolean eligible, captured, dragging, blocked, dismissing;

        CappedScrollView(Activity activity, Dialog dialog, View header) {
            super(activity);
            owner = activity;
            this.dialog = dialog;
            this.header = header;
            ViewConfiguration configuration = ViewConfiguration.get(activity);
            touchSlop = configuration.getScaledTouchSlop();
            minimumFling = Math.max(configuration.getScaledMinimumFlingVelocity(), VaultUi.dp(activity, 500));
            maximumFling = configuration.getScaledMaximumFlingVelocity();
            setOverScrollMode(View.OVER_SCROLL_NEVER);
        }

        @Override public boolean dispatchTouchEvent(MotionEvent event) {
            if (dismissing) return true;
            int action = event.getActionMasked();
            if (action == MotionEvent.ACTION_DOWN) {
                animate().cancel();
                setTranslationY(0);
                clearGesture();
                startX = event.getRawX();
                startY = event.getRawY();
                pointer = event.getPointerId(0);
                // The title and handle can drag even if the content is a little scrolled.
                eligible = event.getY() + getScrollY() <= header.getBottom() || !canScrollVertically(-1);
                velocity = VelocityTracker.obtain();
            } else if (action == MotionEvent.ACTION_POINTER_DOWN) {
                // A second finger cancels a drag; never jump to a different pointer.
                blocked = true;
                eligible = false;
                if (dragging) {
                    dragging = false;
                    settle(false);
                }
            }
            if (velocity != null) {
                // Track screen coordinates so translating the sheet cannot distort release speed.
                MotionEvent movement = MotionEvent.obtain(event);
                movement.offsetLocation(event.getRawX() - event.getX(), event.getRawY() - event.getY());
                velocity.addMovement(movement);
                movement.recycle();
            }
            boolean handled = super.dispatchTouchEvent(event);
            if (action == MotionEvent.ACTION_UP || action == MotionEvent.ACTION_CANCEL) clearGesture();
            return handled;
        }

        @Override public boolean onInterceptTouchEvent(MotionEvent event) {
            return captureDrag(event) || super.onInterceptTouchEvent(event);
        }

        /** Non-clickable title/help text sends its gesture straight to onTouchEvent. */
        private boolean captureDrag(MotionEvent event) {
            if (captured) return true;
            if (event.getActionMasked() == MotionEvent.ACTION_MOVE && eligible && !blocked) {
                float dx = event.getRawX() - startX;
                float dy = event.getRawY() - startY;
                if (Math.abs(dx) > touchSlop && Math.abs(dx) >= Math.abs(dy)) {
                    blocked = true;
                } else if (dy > touchSlop && dy > Math.abs(dx)) {
                    captured = dragging = true;
                    // End native scrolling; interception also cancels a child row's tap.
                    MotionEvent cancel = MotionEvent.obtain(event);
                    cancel.setAction(MotionEvent.ACTION_CANCEL);
                    super.onTouchEvent(cancel);
                    cancel.recycle();
                    if (getParent() != null) getParent().requestDisallowInterceptTouchEvent(true);
                    setTranslationY(Math.max(0, dy - touchSlop));
                    return true;
                } else if (dy < -touchSlop) {
                    // Upward gestures belong to the content for the rest of this touch sequence.
                    eligible = false;
                }
            }
            return false;
        }

        // Only drags are handled here; native child buttons, including Close, expose click actions.
        @android.annotation.SuppressLint("ClickableViewAccessibility")
        @Override public boolean onTouchEvent(MotionEvent event) {
            if (!captureDrag(event)) return super.onTouchEvent(event);
            int action = event.getActionMasked();
            if (action == MotionEvent.ACTION_MOVE && dragging) {
                setTranslationY(Math.max(0, event.getRawY() - startY - touchSlop));
            } else if (action == MotionEvent.ACTION_UP && dragging) {
                velocity.computeCurrentVelocity(1000, maximumFling);
                float verticalSpeed = velocity.getYVelocity(pointer);
                float horizontalSpeed = velocity.getXVelocity(pointer);
                float distance = getTranslationY();
                boolean enoughDistance = distance >= Math.max(VaultUi.dp(owner, 56), getHeight() * 0.25f);
                boolean downwardFling = distance > touchSlop * 2 && verticalSpeed >= minimumFling
                        && verticalSpeed > Math.abs(horizontalSpeed);
                // Reversing into a deliberate upward fling returns the sheet to its original position.
                settle(verticalSpeed > -minimumFling && (enoughDistance || downwardFling));
                dragging = false;
            } else if (action == MotionEvent.ACTION_CANCEL && dragging) {
                settle(false);
                dragging = false;
            }
            return true;
        }

        private void settle(boolean dismiss) {
            dismissing = dismiss;
            animate().cancel();
            animate().translationY(dismiss ? getHeight() : 0).setDuration(dismiss ? 160 : 180)
                    .setInterpolator(new DecelerateInterpolator())
                    .withEndAction(dismiss ? dialog::dismiss : null).start();
        }

        private void clearGesture() {
            if (velocity != null) { velocity.recycle(); velocity = null; }
            pointer = MotionEvent.INVALID_POINTER_ID;
            eligible = captured = dragging = blocked = false;
        }

        @Override protected void onDetachedFromWindow() {
            animate().cancel();
            animate().withEndAction(null);
            clearGesture();
            super.onDetachedFromWindow();
        }

        @Override protected void onMeasure(int widthMeasureSpec, int heightMeasureSpec) {
            owner.getWindow().getDecorView().getWindowVisibleDisplayFrame(visible);
            int available = visible.height();
            if (available <= 0) available = owner.getResources().getDisplayMetrics().heightPixels;
            int maximum = Math.max(VaultUi.dp(owner, 96), Math.round(available * 0.9f));
            if (MeasureSpec.getMode(heightMeasureSpec) != MeasureSpec.UNSPECIFIED) {
                maximum = Math.min(maximum, MeasureSpec.getSize(heightMeasureSpec));
            }
            super.onMeasure(widthMeasureSpec, MeasureSpec.makeMeasureSpec(maximum, MeasureSpec.AT_MOST));
        }
    }
}
