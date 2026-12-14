package net.pp3345.ykdroid;

import android.Manifest;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.hardware.Camera;
import android.net.Uri;
import android.os.Bundle;
import android.provider.Settings;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.DecodeHintType;
import com.google.zxing.PlanarYUVLuminanceSource;
import com.google.zxing.Result;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeReader;

import java.util.Arrays;
import java.util.Collections;
import java.util.EnumMap;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/** Foreground camera scanner. QR connection secrets never enter logs or saved state. */
@SuppressWarnings("deprecation")
@android.annotation.TargetApi(33)
public final class PasskeyQrActivity extends Activity implements SurfaceHolder.Callback, YkDroidApplication.LockListener {
    static final String RESULT_QR = "fido_qr";
    private static final int CAMERA_PERMISSION = 1;
    private final ExecutorService decoder = Executors.newSingleThreadExecutor();
    private final AtomicBoolean decoding = new AtomicBoolean();
    private SurfaceView preview;
    private TextView help;
    private Button cameraAction;
    private Camera camera;
    private boolean surfaceReady;
    private volatile boolean resumed;
    private volatile boolean completed;
    private boolean permissionRequested;
    private long sessionGeneration;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE | WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        sessionGeneration = VaultUi.app(this).sessionGeneration();
        VaultUi.app(this).listen(this);
        permissionRequested = state != null && state.getBoolean("camera_permission_requested", false);
        LinearLayout layout = VaultUi.column(this);
        int padding = VaultUi.dp(this, 16);
        layout.setPadding(padding, 0, padding, padding);
        help = VaultUi.text(this, getString(R.string.passkey_qr_help), 16);
        help.setPadding(0, VaultUi.dp(this, 8), 0, VaultUi.dp(this, 16));
        layout.addView(help, new LinearLayout.LayoutParams(-1, -2));
        cameraAction = VaultUi.action(this, layout, R.string.scanner_allow_camera, this::retryCamera);
        cameraAction.setVisibility(View.GONE);
        preview = new SurfaceView(this);
        layout.addView(preview, new LinearLayout.LayoutParams(-1, 0, 1));
        VaultUi.attach(this, layout, getString(R.string.scanner_title), -1, null);
        preview.getHolder().addCallback(this);
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED)
            requestCameraPermission();
    }

    @Override protected void onResume() {
        super.onResume();
        if (!sessionAvailable()) return;
        resumed = true;
        if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) startCamera();
        else showPermissionAction();
    }
    @Override protected void onPause() { resumed = false; stopCamera(); super.onPause(); }
    @Override protected void onDestroy() {
        completed = true;
        VaultUi.app(this).unlisten(this);
        stopCamera(); decoder.shutdownNow(); super.onDestroy();
    }
    @Override protected void onSaveInstanceState(Bundle state) {
        state.putBoolean("camera_permission_requested", permissionRequested);
        super.onSaveInstanceState(state);
    }
    @Override public void onVaultLocked() {
        completed = true;
        stopCamera();
        setResult(RESULT_CANCELED);
        finish();
    }
    @Override public void surfaceCreated(SurfaceHolder holder) { surfaceReady = true; startCamera(); }
    @Override public void surfaceChanged(SurfaceHolder holder, int format, int width, int height) { }
    @Override public void surfaceDestroyed(SurfaceHolder holder) { surfaceReady = false; stopCamera(); }

    @Override public void onRequestPermissionsResult(int code, String[] permissions, int[] grants) {
        super.onRequestPermissionsResult(code, permissions, grants);
        if (code != CAMERA_PERMISSION || !sessionAvailable()) return;
        if (grants.length > 0 && grants[0] == PackageManager.PERMISSION_GRANTED) startCamera();
        else showPermissionAction();
    }

    private boolean sessionAvailable() {
        YkDroidApplication app = VaultUi.app(this);
        app.checkExpiry();
        if (!app.vaultOpen() || app.sessionGeneration() != sessionGeneration) {
            onVaultLocked();
            return false;
        }
        return !isFinishing() && !isDestroyed();
    }

    private void requestCameraPermission() {
        if (!sessionAvailable()) return;
        permissionRequested = true;
        requestPermissions(new String[]{Manifest.permission.CAMERA}, CAMERA_PERMISSION);
    }

    private boolean needsSettings() {
        return permissionRequested && !shouldShowRequestPermissionRationale(Manifest.permission.CAMERA);
    }

    private void showPermissionAction() {
        help.setText(R.string.passkey_camera_permission);
        cameraAction.setText(needsSettings() ? R.string.scanner_open_settings : R.string.scanner_allow_camera);
        cameraAction.setVisibility(View.VISIBLE);
    }

    private void retryCamera() {
        if (!sessionAvailable()) return;
        VaultUi.app(this).userActivity();
        if (checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) startCamera();
        else if (needsSettings()) {
            startActivity(new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                    Uri.fromParts("package", getPackageName(), null)));
        } else requestCameraPermission();
    }

    private void startCamera() {
        if (!resumed || !surfaceReady || completed || camera != null || !sessionAvailable() ||
                checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) return;
        try {
            int id = 0;
            Camera.CameraInfo info = new Camera.CameraInfo();
            for (int i = 0; i < Camera.getNumberOfCameras(); i++) {
                Camera.getCameraInfo(i, info);
                if (info.facing == Camera.CameraInfo.CAMERA_FACING_BACK) { id = i; break; }
            }
            Camera.CameraInfo selected = new Camera.CameraInfo();
            Camera.getCameraInfo(id, selected);
            camera = Camera.open(id);
            Camera.Parameters parameters = camera.getParameters();
            Camera.Size best = null;
            for (Camera.Size size : parameters.getSupportedPreviewSizes()) {
                if (size.width * size.height <= 1280 * 720 && (best == null || size.width * size.height > best.width * best.height)) best = size;
            }
            if (best != null) parameters.setPreviewSize(best.width, best.height);
            parameters.setPreviewFormat(android.graphics.ImageFormat.NV21);
            if (parameters.getSupportedFocusModes() != null &&
                    parameters.getSupportedFocusModes().contains(Camera.Parameters.FOCUS_MODE_CONTINUOUS_PICTURE))
                parameters.setFocusMode(Camera.Parameters.FOCUS_MODE_CONTINUOUS_PICTURE);
            camera.setParameters(parameters);
            Camera.Size size = camera.getParameters().getPreviewSize();
            final int width = size.width, height = size.height;
            int degrees = getWindowManager().getDefaultDisplay().getRotation() * 90;
            int orientation = selected.facing == Camera.CameraInfo.CAMERA_FACING_FRONT
                    ? (360 - (selected.orientation + degrees) % 360) % 360
                    : (selected.orientation - degrees + 360) % 360;
            camera.setDisplayOrientation(orientation);
            camera.setPreviewDisplay(preview.getHolder());
            camera.setPreviewCallback((bytes, source) -> {
                if (completed || bytes == null || !decoding.compareAndSet(false, true)) return;
                final byte[] frame = bytes.clone();
                try { decoder.execute(() -> decode(frame, width, height)); }
                catch (RuntimeException error) { Arrays.fill(frame, (byte) 0); decoding.set(false); }
            });
            camera.startPreview();
            help.setText(R.string.passkey_qr_help);
            cameraAction.setVisibility(View.GONE);
        } catch (Exception error) {
            stopCamera(); help.setText(R.string.scanner_camera_failed);
            cameraAction.setText(R.string.scanner_retry_camera);
            cameraAction.setVisibility(View.VISIBLE);
        }
    }

    private void decode(byte[] bytes, int width, int height) {
        try {
            if (completed || !resumed) return;
            QRCodeReader reader = new QRCodeReader();
            Map<DecodeHintType, Object> hints = new EnumMap<>(DecodeHintType.class);
            hints.put(DecodeHintType.POSSIBLE_FORMATS, Collections.singletonList(BarcodeFormat.QR_CODE));
            hints.put(DecodeHintType.TRY_HARDER, Boolean.TRUE);
            PlanarYUVLuminanceSource source = new PlanarYUVLuminanceSource(bytes, width, height, 0, 0, width, height, false);
            Result result = reader.decode(new BinaryBitmap(new HybridBinarizer(source)), hints);
            String text = result.getText();
            if (text.length() <= 8192 && text.startsWith("FIDO:/")) {
                completed = true;
                runOnUiThread(() -> {
                    if (!sessionAvailable()) return;
                    if (!resumed) { setResult(RESULT_CANCELED); finish(); return; }
                    setResult(RESULT_OK, new Intent().putExtra(RESULT_QR, text));
                    finish();
                });
            }
        } catch (Exception ignored) { }
        finally { Arrays.fill(bytes, (byte) 0); decoding.set(false); }
    }

    private void stopCamera() {
        if (camera == null) return;
        Camera previous = camera;
        camera = null;
        try { previous.setPreviewCallback(null); previous.stopPreview(); } catch (RuntimeException ignored) { }
        try { previous.release(); } catch (RuntimeException ignored) { }
    }
}
