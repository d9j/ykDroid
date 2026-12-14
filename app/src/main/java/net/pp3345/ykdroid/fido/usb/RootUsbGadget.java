package net.pp3345.ykdroid.fido.usb;

import android.content.Context;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.os.Build;
import android.os.Process;
import android.util.Log;

import net.pp3345.ykdroid.BuildConfig;
import net.pp3345.ykdroid.yubikey.YubiOtpEmulator;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Session-scoped bridge to the root-only USB HID gadget helper. No credential or
 * approval logic runs in that helper. Call start() on a worker thread; callbacks
 * also run on worker threads. Each received report belongs to its listener.
 * close() is asynchronous and idempotent, including during root authorization.
 */
public final class RootUsbGadget implements AutoCloseable {
    public static final String RESTORE_FAILURE_MESSAGE =
            "USB settings could not be restored. Reconnect the USB cable.";

    public interface Listener {
        void onReady();
        void onReport(byte[] ownedReport);
        void onClosed(String message);
        default void onOtpSetReport(byte[] ownedReport) { Arrays.fill(ownedReport, (byte) 0); }
        default byte[] onOtpGetReport() { return new byte[YubiOtpEmulator.FEATURE_REPORT_SIZE]; }
    }

    private static final class OutgoingFrame {
        final int type;
        final int requestId;
        final byte[] payload;

        OutgoingFrame(int type, int requestId, byte[] payload) {
            this.type = type;
            this.requestId = requestId;
            this.payload = payload;
        }

        void wipe() {
            if (payload != null) Arrays.fill(payload, (byte) 0);
        }
    }

    private static final long START_TIMEOUT_MS = 20_000;
    private static final long CLOSE_TIMEOUT_MS = 9_000;
    private final String apk;
    private final int uid;
    private final Listener listener;
    // A maximum CTAPHID message needs about seventy reports, plus control/OTP traffic.
    private final ArrayBlockingQueue<OutgoingFrame> outgoing = new ArrayBlockingQueue<>(192);
    private final AtomicBoolean started = new AtomicBoolean();
    private final AtomicBoolean closing = new AtomicBoolean();
    private final AtomicBoolean notified = new AtomicBoolean();
    private final CountDownLatch authenticated = new CountDownLatch(1);
    private final CountDownLatch readySignal = new CountDownLatch(1);
    private final CountDownLatch ended = new CountDownLatch(1);
    private volatile boolean ready;
    private volatile boolean otpActive;
    private volatile LocalServerSocket server;
    private volatile LocalSocket socket;
    private volatile java.lang.Process process;
    private volatile Thread writer;
    private volatile String failure = "USB emulation could not start.";
    private volatile String closingMessage = "USB emulation stopped.";
    private final Object processLock = new Object();

    public RootUsbGadget(Context context, Listener listener) {
        if (context == null || listener == null) throw new IllegalArgumentException("Missing USB session owner.");
        apk = context.getApplicationInfo().sourceDir;
        uid = Process.myUid();
        this.listener = listener;
    }

    /** Returns true if the YubiKey OTP/HMAC-SHA1 USB interface is active alongside FIDO2. */
    public boolean isOtpActive() {
        return ready && otpActive;
    }

    /** Waits at most twenty seconds for root authorization, setup and READY. */
    public void start() throws IOException {
        if (Build.VERSION.SDK_INT < 26) throw new IOException("USB emulation requires Android 8 or newer.");
        if (!started.compareAndSet(false, true)) throw new IOException("USB emulation was already started.");
        if (closing.get()) throw new IOException("USB emulation was cancelled.");
        final long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(START_TIMEOUT_MS);
        final byte[] nonce = new byte[32];
        new SecureRandom().nextBytes(nonce);
        final String name = "ykdroid-usb-" + hex(nonce);
        try {
            server = new LocalServerSocket(name);
            if (closing.get()) throw new IOException("USB emulation was cancelled.");
            Thread accept = daemon("ykdroid-usb-accept", () -> acceptHelper(nonce, deadline));
            accept.start();
            String appProcess = new File("/system/bin/app_process64").isFile()
                    ? "/system/bin/app_process64" : "/system/bin/app_process";
            String command = "CLASSPATH=" + shellQuote(apk)
                    + " exec " + appProcess + " /system/bin --nice-name=ykdroid-usb "
                    + UsbGadgetHelper.class.getName() + " bridge " + name + " " + hex(nonce) + " " + uid;
            // su displays its normal authorization prompt if this app has no grant.
            synchronized (processLock) {
                if (closing.get()) throw new IOException("USB emulation was cancelled.");
                process = new ProcessBuilder("su", "-c", command).start();
            }
            drain(process.getInputStream());
            drain(process.getErrorStream());
            daemon("ykdroid-usb-process", () -> {
                try { process.waitFor(); }
                catch (InterruptedException ignored) { Thread.currentThread().interrupt(); }
                if (!closing.get()) fail("Root access was not granted or the USB helper stopped.");
            }).start();
            await(authenticated, deadline);
            if (closing.get() || socket == null) throw new IOException(failure);
            await(readySignal, deadline);
            if (!ready || closing.get()) throw new IOException(failure);
        } catch (IOException | RuntimeException e) {
            if (!closing.get()) closingMessage = failure != null ? failure : "Root authorization or USB setup failed.";
            close();
            if (e instanceof IOException) throw (IOException) e;
            throw new IOException("USB emulation could not start.", e);
        } finally {
            Arrays.fill(nonce, (byte) 0);
        }
    }

    /** Enqueues one complete 64-byte FIDO2 CTAPHID report without blocking the caller. */
    public void writeReport(byte[] report) throws IOException {
        if (report == null || report.length != UsbGadgetHelper.REPORT_SIZE)
            throw new IOException("A USB HID report must contain 64 bytes.");
        if (!ready || closing.get()) throw new IOException("USB emulation is not active.");
        enqueue(new OutgoingFrame(UsbGadgetHelper.OUTPUT_REPORT, 0, report.clone()));
    }

    private void enqueue(OutgoingFrame frame) throws IOException {
        if (!outgoing.offer(frame)) {
            frame.wipe();
            fail("USB connection stopped responding.");
            throw new IOException("USB output queue is full.");
        }
        if (closing.get() && outgoing.remove(frame)) frame.wipe();
    }

    private void acceptHelper(byte[] nonce, long deadline) {
        try {
            while (!closing.get() && System.nanoTime() < deadline) {
                LocalSocket candidate = server.accept();
                boolean accepted = false;
                try {
                    if (candidate.getPeerCredentials().getUid() != 0) continue;
                    candidate.setSoTimeout(2_000);
                    DataInputStream input = new DataInputStream(candidate.getInputStream());
                    if (input.readInt() != UsbGadgetHelper.MAGIC) continue;
                    byte[] received = new byte[32];
                    input.readFully(received);
                    boolean matches = MessageDigest.isEqual(nonce, received);
                    Arrays.fill(received, (byte) 0);
                    if (!matches || closing.get()) continue;
                    DataOutputStream output = new DataOutputStream(candidate.getOutputStream());
                    output.writeByte(UsbGadgetHelper.AUTHENTICATED);
                    output.flush();
                    candidate.setSoTimeout(0);
                    socket = candidate;
                    accepted = true;
                    writer = daemon("ykdroid-usb-write", () -> writeLoop(output));
                    writer.start();
                    daemon("ykdroid-usb-read", () -> readLoop(input)).start();
                    authenticated.countDown();
                    return;
                } catch (IOException ignored) {
                    // Unauthenticated clients never reach gadget setup.
                } finally {
                    if (!accepted) quietlyClose(candidate);
                }
            }
        } catch (IOException e) {
            if (!closing.get()) fail("USB helper authentication failed.");
        } finally {
            authenticated.countDown();
            quietlyClose(server);
        }
    }

    private void readLoop(DataInputStream input) {
        try {
            for (;;) {
                int type = input.readUnsignedByte();
                if (type == UsbGadgetHelper.READY) {
                    int caps = input.readUnsignedByte();
                    if (ready || closing.get()) throw new IOException("Unexpected USB setup response.");
                    otpActive = (caps & UsbGadgetHelper.CAP_OTP) != 0;
                    ready = true;
                    readySignal.countDown();
                    listener.onReady();
                } else if (type == UsbGadgetHelper.INPUT_REPORT) {
                    if (!ready || closing.get()) throw new IOException("USB session is not active.");
                    byte[] report = new byte[UsbGadgetHelper.REPORT_SIZE];
                    input.readFully(report);
                    listener.onReport(report);
                } else if (type == UsbGadgetHelper.OTP_SET_REPORT) {
                    if (!ready || closing.get()) throw new IOException("USB session is not active.");
                    byte[] report = new byte[YubiOtpEmulator.FEATURE_REPORT_SIZE];
                    input.readFully(report);
                    listener.onOtpSetReport(report);
                } else if (type == UsbGadgetHelper.OTP_GET_REPORT_REQ) {
                    if (!ready || closing.get()) throw new IOException("USB session is not active.");
                    int reqId = input.readInt();
                    byte[] report = listener.onOtpGetReport();
                    if (report == null || report.length != YubiOtpEmulator.FEATURE_REPORT_SIZE) {
                        report = new byte[YubiOtpEmulator.FEATURE_REPORT_SIZE];
                    } else {
                        report = report.clone();
                    }
                    enqueue(new OutgoingFrame(UsbGadgetHelper.OTP_GET_REPORT_RESP, reqId, report));
                } else if (type == UsbGadgetHelper.CLOSED) {
                    int reason = input.readUnsignedByte();
                    // Fixed numeric diagnostics only: never log reports or root-process output.
                    if (BuildConfig.DEBUG) Log.i("ykDroidUsb", "Helper closed, reason=" + reason);
                    if (reason != 0) failure = UsbGadgetHelper.message(reason);
                    finish(closing.get() && reason == 0 ? "USB emulation stopped." : failure);
                    return;
                } else throw new IOException("Invalid USB helper response.");
            }
        } catch (IOException | RuntimeException e) {
            if (BuildConfig.DEBUG) Log.i("ykDroidUsb", "Bridge closed, cancellation=" + closing.get());
            if (!closing.get()) failure = "USB connection closed.";
            finish(closing.get() ? "USB emulation stopped." : failure);
        }
    }

    private void writeLoop(DataOutputStream output) {
        try {
            long heartbeat = 0;
            while (!closing.get()) {
                long now = System.nanoTime();
                if (now - heartbeat >= TimeUnit.SECONDS.toNanos(1)) {
                    output.writeByte(UsbGadgetHelper.HEARTBEAT);
                    output.flush();
                    heartbeat = now;
                }
                OutgoingFrame frame;
                try { frame = outgoing.poll(200, TimeUnit.MILLISECONDS); }
                catch (InterruptedException ignored) { continue; }
                if (frame != null) {
                    try {
                        if (!closing.get()) {
                            output.writeByte(frame.type);
                            if (frame.type == UsbGadgetHelper.OTP_GET_REPORT_RESP) {
                                output.writeInt(frame.requestId);
                            }
                            if (frame.payload != null) output.write(frame.payload);
                            output.flush();
                        }
                    } finally { frame.wipe(); }
                }
            }
            output.writeByte(UsbGadgetHelper.STOP);
            output.flush();
        } catch (IOException e) {
            if (!closing.get()) fail("USB connection closed.");
        } finally { eraseQueue(); }
    }

    private void fail(String message) {
        failure = message;
        closingMessage = message;
        readySignal.countDown();
        authenticated.countDown();
        close();
    }

    private void finish(String message) {
        closingMessage = message;
        ended.countDown();
        readySignal.countDown();
        authenticated.countDown();
        close();
        notifyClosed(message);
    }

    @Override public void close() {
        if (!closing.compareAndSet(false, true)) return;
        ready = false;
        otpActive = false;
        quietlyClose(server);
        Thread sending = writer;
        if (sending != null) sending.interrupt();
        eraseQueue();
        daemon("ykdroid-usb-close", () -> {
            try {
                if (socket != null) ended.await(CLOSE_TIMEOUT_MS, TimeUnit.MILLISECONDS);
            } catch (InterruptedException ignored) { Thread.currentThread().interrupt(); }
            finally {
                // EOF also activates the helper's independent rollback watchdog.
                quietlyClose(socket);
                synchronized (processLock) {
                    java.lang.Process child = process;
                    if (child != null) child.destroy();
                }
                authenticated.countDown();
                readySignal.countDown();
                ended.countDown();
                notifyClosed(closingMessage);
            }
        }).start();
    }

    private void notifyClosed(String message) {
        if (notified.compareAndSet(false, true)) {
            try { listener.onClosed(message); }
            catch (RuntimeException ignored) { /* The helper must still be closed. */ }
        }
    }

    private void eraseQueue() {
        OutgoingFrame frame;
        while ((frame = outgoing.poll()) != null) frame.wipe();
    }

    private static void await(CountDownLatch latch, long deadline) throws IOException {
        long remaining = deadline - System.nanoTime();
        try {
            if (remaining <= 0 || !latch.await(remaining, TimeUnit.NANOSECONDS))
                throw new IOException("Root authorization or USB setup timed out.");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("USB setup was cancelled.", e);
        }
    }

    private static Thread daemon(String name, Runnable runnable) {
        Thread thread = new Thread(runnable, name);
        thread.setDaemon(true);
        return thread;
    }

    private static void drain(InputStream input) {
        daemon("ykdroid-usb-process-output", () -> {
            byte[] buffer = new byte[256];
            try { while (input.read(buffer) != -1) Arrays.fill(buffer, (byte) 0); }
            catch (IOException ignored) { }
            finally {
                Arrays.fill(buffer, (byte) 0);
                try { input.close(); } catch (IOException ignored) { }
            }
        }).start();
    }

    private static void quietlyClose(java.io.Closeable closeable) {
        if (closeable != null) try { closeable.close(); } catch (IOException ignored) { }
    }

    private static void quietlyClose(LocalServerSocket closeable) {
        if (closeable != null) try { closeable.close(); } catch (IOException ignored) { }
    }

    private static String shellQuote(String value) { return "'" + value.replace("'", "'\"'\"'") + "'"; }

    private static String hex(byte[] bytes) {
        StringBuilder output = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            output.append(Character.forDigit((b >>> 4) & 15, 16));
            output.append(Character.forDigit(b & 15, 16));
        }
        return output.toString();
    }
}
