package net.pp3345.ykdroid.fido.usb;

import android.annotation.TargetApi;
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.os.Build;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;
import android.system.StructStat;

import net.pp3345.ykdroid.BuildConfig;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Root app_process entry point. Bridges fixed-size FIDO2 CTAPHID reports and 8-byte
 * YubiKey OTP Feature Reports only: it never opens vaults, interprets CTAP/HMAC secrets,
 * or approves requests.
 *
 * A separate app_process watchdog owns every configfs mutation. It discovers any standard
 * Android ConfigFS USB gadget (regardless of ADB/MTP/charging USB mode), snapshots existing
 * links and descriptors, configures a composite YubiKey OTP+FIDO (or FIDO-only) gadget using
 * f_hid and/or FunctionFS, and restores all original state when the bridge stops or crashes.
 */
@TargetApi(26)
public final class UsbGadgetHelper {
    static final int REPORT_SIZE = 64;
    static final int OTP_REPORT_SIZE = 8;
    static final int MAGIC = 0x594b5531;
    static final int AUTHENTICATED = 1;
    static final int READY = 2;
    static final int INPUT_REPORT = 3;
    static final int CLOSED = 4;
    static final int HEARTBEAT = 5;
    static final int OUTPUT_REPORT = 6;
    static final int STOP = 7;
    static final int OTP_SET_REPORT = 11;
    static final int OTP_GET_REPORT_REQ = 12;
    static final int OTP_GET_REPORT_RESP = 13;

    static final int CAP_FIDO = 1;
    static final int CAP_OTP = 2;
    private static final int ESHUTDOWN = 108; // Linux ESHUTDOWN (not exposed in android.system.OsConstants)

    private static final int WATCHDOG_PREPARE_FFS = 20;
    private static final int BRIDGE_FFS_READY = 21;
    private static final int WATCHDOG_READY = 8;
    private static final int WATCHDOG_DONE = 9;
    private static final int WATCHDOG_FAILED = 10;
    private static final long HEARTBEAT_TIMEOUT_NS = TimeUnit.SECONDS.toNanos(8);
    private static final File GADGET_ROOT = new File("/config/usb_gadget");
    private static final File FFS_BASE = new File("/dev/usb-ffs");
    private static final String FIDO_HID_NAME = "hid.ykdroid";
    private static final String FIDO_FFS_NAME = "ffs.ykfido";
    private static final String OTP_FFS_NAME = "ffs.ykotp";
    private static final String FIDO_LINK_NAME = "ykdroid.fido";
    private static final String OTP_LINK_NAME = "ykdroid.otp";
    private static final File FIDO_FFS_MOUNT = new File(FFS_BASE, "ykdroid-fido");
    private static final File OTP_FFS_MOUNT = new File(FFS_BASE, "ykdroid-otp");

    private UsbGadgetHelper() { }

    public static void main(String[] args) {
        if (Build.VERSION.SDK_INT < 26) return;
        if (Os.getuid() != 0) return;
        try {
            if (args.length == 4 && "bridge".equals(args[0])) {
                bridge(args[1], decodeNonce(args[2]), parseUid(args[3]));
            } else if (args.length == 3 && "watchdog".equals(args[0])) {
                watchdog(args[1], decodeNonce(args[2]));
            }
        } catch (Exception | LinkageError e) {
            if (BuildConfig.DEBUG) android.util.Log.d("ykDroidUsb", "Helper error: " + e.getClass().getSimpleName());
        }
    }

    static String message(int reason) {
        if (reason == 1) return "USB gadget ConfigFS or HID/FunctionFS support is unavailable on this kernel.";
        if (reason == 3) return "USB connection stopped responding.";
        if (reason == 4) return RootUsbGadget.RESTORE_FAILURE_MESSAGE;
        if (reason == 5 || reason == 8) return "USB HID endpoint disconnected.";
        return "USB emulation could not start or the connection closed.";
    }

    private static void bridge(String name, byte[] nonce, int uid) throws IOException {
        if (!name.matches("ykdroid-usb-[0-9a-f]{64}")) throw new IOException("Invalid bridge address.");
        Bridge session = new Bridge();
        Thread shutdown = new Thread(session::stop, "ykdroid-usb-shutdown");
        Runtime.getRuntime().addShutdownHook(shutdown);
        int reason = 2;
        try {
            session.socket = new LocalSocket();
            session.socket.connect(new LocalSocketAddress(name, LocalSocketAddress.Namespace.ABSTRACT));
            if (session.socket.getPeerCredentials().getUid() != uid) {
                throw new IOException("Unexpected bridge owner.");
            }
            session.socket.setSoTimeout(2_000);
            session.output = new DataOutputStream(session.socket.getOutputStream());
            DataInputStream input = new DataInputStream(session.socket.getInputStream());
            session.output.writeInt(MAGIC);
            session.output.write(nonce);
            session.output.flush();
            if (input.readUnsignedByte() != AUTHENTICATED) throw new IOException("Bridge authentication failed.");
            session.socket.setSoTimeout(1_000);
            session.lastClientHeartbeat = System.nanoTime();
            session.initWakeupPipe();
            daemon("ykdroid-usb-control", () -> session.readControl(input)).start();

            // Verify ConfigFS presence before spawning watchdog.
            GadgetOwner.discover();
            session.watchdog = new WatchdogProcess(nonce, session);
            WatchdogResult started = session.watchdog.start();
            if (!started.hidgPath.isEmpty()) {
                session.openHid(started.hidgPath);
            }
            session.sendReady(started.capabilities);
            if (!started.hidgPath.isEmpty()) {
                session.transferHidg();
            } else {
                session.transferFfsFido();
            }
            reason = session.reason;
        } catch (UnsupportedSetup e) {
            reason = 1;
        } catch (IOException | RuntimeException e) {
            reason = session.stopping.get() ? session.reason : (session.reason == 0 ? 2 : session.reason);
        } finally {
            session.stop();
            session.closeAllEndpoints();
            if (session.watchdog != null && !session.watchdog.finish()) reason = 4;
            try {
                if (session.output != null) {
                    synchronized (session.outputLock) {
                        session.output.writeByte(CLOSED);
                        session.output.writeByte(reason);
                        session.output.flush();
                    }
                }
            } catch (IOException ignored) { }
            close(session.socket);
            session.eraseQueue();
            Arrays.fill(nonce, (byte) 0);
            try { Runtime.getRuntime().removeShutdownHook(shutdown); }
            catch (IllegalStateException ignored) { }
        }
    }

    private static final class WatchdogResult {
        final String hidgPath;
        final int capabilities;
        WatchdogResult(String hidgPath, int capabilities) {
            this.hidgPath = hidgPath;
            this.capabilities = capabilities;
        }
    }

    private static final class Bridge {
        final AtomicBoolean stopping = new AtomicBoolean();
        final AtomicBoolean wakeupPending = new AtomicBoolean();
        final ArrayBlockingQueue<byte[]> pending = new ArrayBlockingQueue<>(128);
        final Object outputLock = new Object();
        final AtomicInteger otpRequestSeq = new AtomicInteger(1);
        final Object otpRespLock = new Object();
        int pendingOtpReqId;
        byte[] pendingOtpResponse;
        volatile long lastClientHeartbeat;
        volatile int reason;
        LocalSocket socket;
        DataOutputStream output;
        FileDescriptor hid;
        FileDescriptor fidoEp0;
        FileDescriptor fidoEpIn;
        FileDescriptor fidoEpOut;
        FileDescriptor otpEp0;
        FileDescriptor wakeupRead;
        FileDescriptor wakeupWrite;
        WatchdogProcess watchdog;

        void initWakeupPipe() {
            try {
                FileDescriptor[] pipe = Os.pipe();
                wakeupRead = pipe[0];
                wakeupWrite = pipe[1];
            } catch (ErrnoException ignored) { }
        }

        void signalWakeup() {
            FileDescriptor fd = wakeupWrite;
            if (fd == null || !wakeupPending.compareAndSet(false, true)) return;
            try { Os.write(fd, new byte[]{1}, 0, 1); }
            catch (ErrnoException | IOException ignored) { wakeupPending.set(false); }
        }

        void drainWakeup() {
            FileDescriptor fd = wakeupRead;
            if (fd == null) return;
            byte[] one = new byte[1];
            try { Os.read(fd, one, 0, 1); }
            catch (ErrnoException | IOException ignored) { }
            finally { wakeupPending.set(false); }
        }

        void sendReady(int capabilities) throws IOException {
            synchronized (outputLock) {
                output.writeByte(READY);
                output.writeByte(capabilities);
                output.flush();
            }
        }

        void sendFidoInputReport(byte[] report) throws IOException {
            synchronized (outputLock) {
                output.writeByte(INPUT_REPORT);
                output.write(report, 0, REPORT_SIZE);
                output.flush();
            }
        }

        void sendOtpSetReport(byte[] report) throws IOException {
            synchronized (outputLock) {
                output.writeByte(OTP_SET_REPORT);
                output.write(report, 0, OTP_REPORT_SIZE);
                output.flush();
            }
        }

        byte[] requestOtpGetReport() throws IOException {
            int reqId = otpRequestSeq.getAndIncrement();
            synchronized (otpRespLock) {
                pendingOtpReqId = reqId;
                pendingOtpResponse = null;
            }
            synchronized (outputLock) {
                output.writeByte(OTP_GET_REPORT_REQ);
                output.writeInt(reqId);
                output.flush();
            }
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
            synchronized (otpRespLock) {
                while (!stopping.get() && pendingOtpResponse == null) {
                    long remainingMs = TimeUnit.NANOSECONDS.toMillis(deadline - System.nanoTime());
                    if (remainingMs <= 0) break;
                    try { otpRespLock.wait(remainingMs); }
                    catch (InterruptedException e) { Thread.currentThread().interrupt(); break; }
                }
                byte[] resp = pendingOtpResponse;
                pendingOtpResponse = null;
                pendingOtpReqId = 0;
                return resp != null ? resp : new byte[OTP_REPORT_SIZE];
            }
        }

        void readControl(DataInputStream input) {
            StructPollfd control = new StructPollfd();
            control.fd = socket.getFileDescriptor();
            control.events = (short) OsConstants.POLLIN;
            try {
                while (!stopping.get()) {
                    if (expired()) { reason = 3; break; }
                    control.revents = 0;
                    try {
                        if (Os.poll(new StructPollfd[]{control}, 1_000) == 0) continue;
                    } catch (ErrnoException error) {
                        if (error.errno == OsConstants.EINTR) continue;
                        throw error;
                    }
                    if ((control.revents & (OsConstants.POLLERR | OsConstants.POLLHUP | OsConstants.POLLNVAL)) != 0) {
                        break;
                    }
                    if ((control.revents & OsConstants.POLLIN) == 0) continue;
                    int type = input.readUnsignedByte();
                    if (type == HEARTBEAT) {
                        lastClientHeartbeat = System.nanoTime();
                    } else if (type == OUTPUT_REPORT) {
                        byte[] report = new byte[REPORT_SIZE];
                        input.readFully(report);
                        if (!pending.offer(report)) {
                            Arrays.fill(report, (byte) 0);
                            reason = 3;
                            break;
                        }
                        signalWakeup();
                    } else if (type == OTP_GET_REPORT_RESP) {
                        int reqId = input.readInt();
                        byte[] report = new byte[OTP_REPORT_SIZE];
                        input.readFully(report);
                        synchronized (otpRespLock) {
                            if (reqId == pendingOtpReqId) {
                                pendingOtpResponse = report;
                                otpRespLock.notifyAll();
                            } else {
                                Arrays.fill(report, (byte) 0);
                            }
                        }
                    } else if (type == STOP) {
                        break;
                    } else {
                        reason = 2;
                        break;
                    }
                }
            } catch (IOException | ErrnoException e) {
                if (!stopping.get()) reason = 2;
            } finally {
                stop();
            }
        }

        boolean expired() { return System.nanoTime() - lastClientHeartbeat > HEARTBEAT_TIMEOUT_NS; }

        void stop() {
            stopping.set(true);
            signalWakeup();
            synchronized (otpRespLock) { otpRespLock.notifyAll(); }
            closeAllEndpoints();
            WatchdogProcess guardian = watchdog;
            if (guardian != null) guardian.requestStop();
        }

        synchronized void closeAllEndpoints() {
            closeFd(hid); hid = null;
            closeFd(fidoEpOut); fidoEpOut = null;
            closeFd(fidoEpIn); fidoEpIn = null;
            closeFd(fidoEp0); fidoEp0 = null;
            closeFd(otpEp0); otpEp0 = null;
            closeFd(wakeupRead); wakeupRead = null;
            closeFd(wakeupWrite); wakeupWrite = null;
        }

        synchronized void openHid(String path) throws IOException {
            if (stopping.get()) throw new IOException("USB setup was cancelled.");
            try { hid = Os.open(path, OsConstants.O_RDWR | OsConstants.O_NONBLOCK | cloexecFlag(), 0); }
            catch (ErrnoException e) { throw new IOException("Cannot open the USB HID endpoint.", e); }
        }

        /** Prepares FunctionFS ep0 (and data endpoints) before watchdog binds UDC. */
        synchronized int prepareFfsEndpoints(String fidoMount, String otpMount) {
            int readyCaps = 0;
            if (fidoMount != null && !fidoMount.isEmpty()) {
                try {
                    FileDescriptor ep0 = Os.open(new File(fidoMount, "ep0").getAbsolutePath(),
                            OsConstants.O_RDWR | cloexecFlag(), 0);
                    byte[] descs = FunctionFsHidDescriptors.fidoDescriptors();
                    byte[] strs = FunctionFsHidDescriptors.strings("Yubico YubiKey FIDO");
                    writeFully(ep0, descs);
                    writeFully(ep0, strs);
                    FileDescriptor epIn = Os.open(new File(fidoMount, "ep1").getAbsolutePath(),
                            OsConstants.O_WRONLY | cloexecFlag(), 0);
                    FileDescriptor epOut = Os.open(new File(fidoMount, "ep2").getAbsolutePath(),
                            OsConstants.O_RDONLY | cloexecFlag(), 0);
                    fidoEp0 = ep0;
                    fidoEpIn = epIn;
                    fidoEpOut = epOut;
                    daemon("ykdroid-ffs-fido-ep0", () -> serveEp0(ep0, FunctionFsHidDescriptors.FIDO_REPORT_DESCRIPTOR, false)).start();
                    readyCaps |= CAP_FIDO;
                } catch (Exception e) {
                    closeFd(fidoEpOut); fidoEpOut = null;
                    closeFd(fidoEpIn); fidoEpIn = null;
                    closeFd(fidoEp0); fidoEp0 = null;
                }
            }
            if (otpMount != null && !otpMount.isEmpty()) {
                try {
                    FileDescriptor ep0 = Os.open(new File(otpMount, "ep0").getAbsolutePath(),
                            OsConstants.O_RDWR | cloexecFlag(), 0);
                    byte[] descs = FunctionFsHidDescriptors.otpDescriptors();
                    byte[] strs = FunctionFsHidDescriptors.strings("Yubico YubiKey OTP");
                    writeFully(ep0, descs);
                    writeFully(ep0, strs);
                    otpEp0 = ep0;
                    daemon("ykdroid-ffs-otp-ep0", () -> serveEp0(ep0, FunctionFsHidDescriptors.OTP_REPORT_DESCRIPTOR, true)).start();
                    readyCaps |= CAP_OTP;
                } catch (Exception e) {
                    closeFd(otpEp0); otpEp0 = null;
                }
            }
            return readyCaps;
        }

        private void serveEp0(FileDescriptor ep0, byte[] reportDescriptor, boolean isOtp) {
            StructPollfd poll = new StructPollfd();
            poll.fd = ep0;
            poll.events = (short) OsConstants.POLLIN;
            byte[] eventBuf = new byte[FunctionFsHidDescriptors.EVENT_SIZE];
            byte[] hidDesc = FunctionFsHidDescriptors.hidDescriptor(reportDescriptor.length);
            byte[] empty = new byte[0];
            while (!stopping.get()) {
                try {
                    poll.revents = 0;
                    if (Os.poll(new StructPollfd[]{poll}, 200) <= 0) continue;
                    if ((poll.revents & OsConstants.POLLNVAL) != 0) break;
                    if ((poll.revents & OsConstants.POLLIN) == 0) continue;
                    int read = Os.read(ep0, eventBuf, 0, eventBuf.length);
                    if (read < FunctionFsHidDescriptors.EVENT_SIZE) continue;
                    FunctionFsHidDescriptors.SetupEvent ev = FunctionFsHidDescriptors.parseEvent(eventBuf, 0);
                    if (ev.type != FunctionFsHidDescriptors.EVENT_SETUP) continue;
                    handleSetup(ep0, ev, hidDesc, reportDescriptor, isOtp, empty);
                } catch (ErrnoException e) {
                    if (e.errno == OsConstants.EINTR || e.errno == OsConstants.EAGAIN
                            || e.errno == ESHUTDOWN || e.errno == OsConstants.EPIPE) continue;
                    if (stopping.get()) break;
                    if (e.errno == OsConstants.EBADF || e.errno == OsConstants.ENODEV) break;
                } catch (IOException e) {
                    if (stopping.get()) break;
                }
            }
        }

        private void handleSetup(FileDescriptor ep0, FunctionFsHidDescriptors.SetupEvent ev,
                                 byte[] hidDesc, byte[] reportDesc, boolean isOtp, byte[] empty)
                throws ErrnoException, IOException {
            int reqType = ev.requestType();
            if (reqType == FunctionFsHidDescriptors.USB_TYPE_STANDARD
                    && ev.bRequest == FunctionFsHidDescriptors.USB_REQ_GET_DESCRIPTOR && ev.isIn()) {
                int descType = (ev.wValue >>> 8) & 0xff;
                if (descType == FunctionFsHidDescriptors.USB_DT_REPORT) {
                    int len = Math.min(ev.wLength, reportDesc.length);
                    Os.write(ep0, reportDesc, 0, len);
                    return;
                }
                if (descType == FunctionFsHidDescriptors.USB_DT_HID) {
                    int len = Math.min(ev.wLength, hidDesc.length);
                    Os.write(ep0, hidDesc, 0, len);
                    return;
                }
            } else if (reqType == FunctionFsHidDescriptors.USB_TYPE_CLASS) {
                if (ev.bRequest == FunctionFsHidDescriptors.HID_REQ_SET_IDLE
                        || ev.bRequest == FunctionFsHidDescriptors.HID_REQ_SET_PROTOCOL) {
                    if (ev.wLength == 0) Os.read(ep0, empty, 0, 0);
                    else {
                        byte[] skip = new byte[Math.min(ev.wLength, 64)];
                        Os.read(ep0, skip, 0, skip.length);
                    }
                    return;
                }
                if (ev.bRequest == FunctionFsHidDescriptors.HID_REQ_GET_PROTOCOL && ev.isIn()) {
                    byte[] resp = new byte[]{1};
                    Os.write(ep0, resp, 0, Math.min(ev.wLength, 1));
                    return;
                }
                if (ev.bRequest == FunctionFsHidDescriptors.HID_REQ_GET_IDLE && ev.isIn()) {
                    byte[] resp = new byte[]{0};
                    Os.write(ep0, resp, 0, Math.min(ev.wLength, 1));
                    return;
                }
                if (isOtp && ev.bRequest == FunctionFsHidDescriptors.HID_REQ_SET_REPORT && !ev.isIn()) {
                    int len = Math.min(ev.wLength, 64);
                    byte[] data = new byte[len];
                    int got = len > 0 ? Os.read(ep0, data, 0, len) : 0;
                    int reportType = (ev.wValue >>> 8) & 0xff;
                    try {
                        if (reportType == 3 && got == OTP_REPORT_SIZE) {
                            sendOtpSetReport(data);
                        }
                    } finally {
                        Arrays.fill(data, (byte) 0);
                    }
                    return;
                }
                if (isOtp && ev.bRequest == FunctionFsHidDescriptors.HID_REQ_GET_REPORT && ev.isIn()) {
                    int reportType = (ev.wValue >>> 8) & 0xff;
                    if (reportType == 3) {
                        byte[] resp = requestOtpGetReport();
                        try {
                            Os.write(ep0, resp, 0, Math.min(ev.wLength, resp.length));
                        } finally {
                            Arrays.fill(resp, (byte) 0);
                        }
                        return;
                    }
                    if (reportType == 1) {
                        byte[] zeros = new byte[Math.min(ev.wLength, OTP_REPORT_SIZE)];
                        Os.write(ep0, zeros, 0, zeros.length);
                        return;
                    }
                }
            }
            // Stall unrecognized setup requests without ioctls: reverse I/O direction on ep0.
            try {
                if (ev.isIn()) Os.read(ep0, empty, 0, 0);
                else Os.write(ep0, empty, 0, 0);
            } catch (ErrnoException ignored) { }
        }

        void transferHidg() throws IOException {
            FileDescriptor descriptor = hid;
            if (descriptor == null) return;
            transferLoop(descriptor, descriptor);
        }

        void transferFfsFido() throws IOException {
            FileDescriptor inEp = fidoEpIn;
            FileDescriptor outEp = fidoEpOut;
            if (inEp == null || outEp == null) return;
            // FunctionFS data endpoints (ep1/ep2) do not implement poll() in Linux f_fs.c;
            // use dedicated blocking reader and writer loops matching adbd's FunctionFS I/O.
            Thread writerThread = daemon("ykdroid-ffs-fido-write", () -> {
                byte[] outgoing = null;
                try {
                    while (!stopping.get()) {
                        if (expired()) { reason = 3; stop(); return; }
                        try { outgoing = pending.poll(200, TimeUnit.MILLISECONDS); }
                        catch (InterruptedException e) { Thread.currentThread().interrupt(); return; }
                        if (outgoing == null) continue;
                        while (!stopping.get()) {
                            try {
                                int count = Os.write(inEp, outgoing, 0, REPORT_SIZE);
                                if (count != REPORT_SIZE) {
                                    if (!stopping.get()) { reason = 7; stop(); }
                                    return;
                                }
                                break;
                            } catch (ErrnoException e) {
                                if (e.errno == OsConstants.EINTR) continue;
                                if (e.errno == OsConstants.EAGAIN || e.errno == ESHUTDOWN || e.errno == OsConstants.EPIPE) {
                                    sleepQuietly(50);
                                    continue;
                                }
                                if (!stopping.get()) { reason = 8; stop(); }
                                return;
                            } catch (IOException e) {
                                if (!stopping.get()) { reason = 8; stop(); }
                                return;
                            }
                        }
                        Arrays.fill(outgoing, (byte) 0);
                        outgoing = null;
                    }
                } finally {
                    if (outgoing != null) Arrays.fill(outgoing, (byte) 0);
                }
            });
            writerThread.start();
            byte[] incoming = new byte[REPORT_SIZE];
            try {
                while (!stopping.get()) {
                    if (expired()) { reason = 3; break; }
                    try {
                        int count = Os.read(outEp, incoming, 0, REPORT_SIZE);
                        if (count == REPORT_SIZE) {
                            sendFidoInputReport(incoming);
                            Arrays.fill(incoming, (byte) 0);
                        } else if (count > 0) {
                            if (stopping.get()) break;
                            reason = 6;
                            throw new IOException("Incomplete USB HID report.");
                        }
                    } catch (ErrnoException e) {
                        if (e.errno == OsConstants.EINTR) continue;
                        if (e.errno == OsConstants.EAGAIN || e.errno == ESHUTDOWN || e.errno == OsConstants.EPIPE) {
                            if (stopping.get()) break;
                            sleepQuietly(50);
                            continue;
                        }
                        if (stopping.get()) break;
                        reason = 8;
                        throw new IOException("USB FunctionFS HID read failed.", e);
                    }
                }
            } finally {
                Arrays.fill(incoming, (byte) 0);
                writerThread.interrupt();
            }
        }

        private void transferLoop(FileDescriptor readFd, FileDescriptor writeFd) throws IOException {
            boolean sharedFd = readFd == writeFd;
            byte[] incoming = new byte[REPORT_SIZE];
            byte[] outgoing = null;
            int transientErrors = 0;
            try {
                while (!stopping.get()) {
                    if (expired()) { reason = 3; break; }
                    if (outgoing == null) outgoing = pending.poll();
                    StructPollfd[] fds = buildPollSet(readFd, writeFd, sharedFd, outgoing != null);
                    try {
                        if (Os.poll(fds, 100) == 0) continue;
                        if (wakeupRead != null && (fds[fds.length - 1].revents & OsConstants.POLLIN) != 0) {
                            drainWakeup();
                        }
                        short readEvents = fds[0].revents;
                        short writeEvents = sharedFd ? readEvents : (outgoing != null ? fds[1].revents : 0);

                        if ((readEvents & OsConstants.POLLNVAL) != 0 || (writeEvents & OsConstants.POLLNVAL) != 0) {
                            if (stopping.get()) break;
                            reason = 5;
                            throw new IOException("USB HID endpoint closed.");
                        }
                        // During initial USB enumeration or host bus reset/suspend, f_hid/ffs can
                        // transiently signal POLLHUP/POLLERR before SET_CONFIGURATION finishes.
                        if (((readEvents | writeEvents) & (OsConstants.POLLERR | OsConstants.POLLHUP)) != 0
                                && (readEvents & OsConstants.POLLIN) == 0
                                && (writeEvents & OsConstants.POLLOUT) == 0) {
                            if (stopping.get()) break;
                            if (++transientErrors > 100) {
                                reason = 5;
                                throw new IOException("USB HID endpoint disconnected.");
                            }
                            sleepQuietly(50);
                            continue;
                        }
                        if ((readEvents & OsConstants.POLLIN) != 0) {
                            int count = Os.read(readFd, incoming, 0, REPORT_SIZE);
                            if (count == REPORT_SIZE) {
                                transientErrors = 0;
                                sendFidoInputReport(incoming);
                                Arrays.fill(incoming, (byte) 0);
                            } else if (count > 0) {
                                if (stopping.get()) break;
                                reason = 6;
                                throw new IOException("Incomplete USB HID report.");
                            }
                        }
                        if (outgoing != null && (writeEvents & OsConstants.POLLOUT) != 0) {
                            int count = Os.write(writeFd, outgoing, 0, REPORT_SIZE);
                            if (count != REPORT_SIZE) {
                                if (stopping.get()) break;
                                reason = 7;
                                throw new IOException("Incomplete USB HID write.");
                            }
                            transientErrors = 0;
                            Arrays.fill(outgoing, (byte) 0);
                            outgoing = null;
                        }
                    } catch (ErrnoException e) {
                        if (e.errno == OsConstants.EAGAIN || e.errno == OsConstants.EINTR) continue;
                        if (e.errno == ESHUTDOWN || e.errno == OsConstants.EPIPE) {
                            // Transient USB bus reset or cable reconnect before host enumerates.
                            if (stopping.get()) break;
                            sleepQuietly(50);
                            continue;
                        }
                        if (stopping.get()) break;
                        reason = 8;
                        if (BuildConfig.DEBUG) android.util.Log.d("ykDroidUsb", "HID syscall errno=" + e.errno);
                        throw new IOException("USB HID transfer failed.", e);
                    }
                }
            } finally {
                Arrays.fill(incoming, (byte) 0);
                if (outgoing != null) Arrays.fill(outgoing, (byte) 0);
            }
        }

        private StructPollfd[] buildPollSet(FileDescriptor readFd, FileDescriptor writeFd,
                                            boolean sharedFd, boolean hasOutgoing) {
            int extra = wakeupRead != null ? 1 : 0;
            int ioCount = sharedFd ? 1 : (hasOutgoing ? 2 : 1);
            StructPollfd[] fds = new StructPollfd[ioCount + extra];
            StructPollfd r = new StructPollfd();
            r.fd = readFd;
            r.events = (short) (OsConstants.POLLIN | (sharedFd && hasOutgoing ? OsConstants.POLLOUT : 0));
            fds[0] = r;
            if (!sharedFd && hasOutgoing) {
                StructPollfd w = new StructPollfd();
                w.fd = writeFd;
                w.events = (short) OsConstants.POLLOUT;
                fds[1] = w;
            }
            if (wakeupRead != null) {
                StructPollfd wake = new StructPollfd();
                wake.fd = wakeupRead;
                wake.events = (short) OsConstants.POLLIN;
                fds[fds.length - 1] = wake;
            }
            return fds;
        }

        void eraseQueue() {
            byte[] report;
            while ((report = pending.poll()) != null) Arrays.fill(report, (byte) 0);
        }
    }

    /** Separate root process: stdin EOF survives destruction of its parent, socket isolates IPC from stdout. */
    private static final class WatchdogProcess {
        final byte[] nonce;
        final Bridge bridge;
        final AtomicBoolean stopped = new AtomicBoolean();
        final CountDownLatch ready = new CountDownLatch(1);
        final CountDownLatch done = new CountDownLatch(1);
        volatile String hidgPath = "";
        volatile int capabilities;
        volatile boolean readyReceived;
        volatile boolean restored;
        volatile java.lang.Process process;
        volatile OutputStream stdinControl;
        volatile LocalServerSocket ipcServer;
        volatile LocalSocket ipcSocket;

        WatchdogProcess(byte[] nonce, Bridge bridge) { this.nonce = nonce; this.bridge = bridge; }

        WatchdogResult start() throws IOException {
            String classPath = System.getenv("CLASSPATH");
            if (classPath == null || !new File(classPath).isFile()) throw new IOException("Missing helper APK.");
            String appProcess = new File("/system/bin/app_process64").isFile()
                    ? "/system/bin/app_process64" : "/system/bin/app_process";
            String wdSocketName = "ykdroid-usb-wd-" + hex(nonce);
            ipcServer = new LocalServerSocket(wdSocketName);
            ProcessBuilder launcher = new ProcessBuilder(appProcess, "/system/bin",
                    "--nice-name=ykdroid-usb-watchdog", UsbGadgetHelper.class.getName(),
                    "watchdog", wdSocketName, hex(nonce));
            launcher.environment().put("CLASSPATH", classPath);
            synchronized (this) {
                if (stopped.get() || bridge.stopping.get()) throw new IOException("USB setup cancelled.");
                process = launcher.start();
                stdinControl = process.getOutputStream();
                DataOutputStream header = new DataOutputStream(stdinControl);
                header.writeInt(MAGIC);
                header.write(nonce);
                header.flush();
            }
            drain(process.getInputStream());
            drain(process.getErrorStream());
            daemon("ykdroid-usb-watchdog-ipc", this::runIpcLoop).start();
            daemon("ykdroid-usb-watchdog-heartbeat", () -> {
                try {
                    while (!stopped.get() && !bridge.stopping.get() && !bridge.expired()) {
                        synchronized (this) {
                            if (stdinControl == null) break;
                            stdinControl.write(HEARTBEAT);
                            stdinControl.flush();
                        }
                        Thread.sleep(1_000);
                    }
                } catch (IOException | InterruptedException e) {
                    if (!bridge.stopping.get()) bridge.reason = 3;
                } finally { requestStop(); }
            }).start();
            try {
                if (!ready.await(8, TimeUnit.SECONDS) || !readyReceived) {
                    throw new IOException("USB watchdog setup failed.");
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("USB setup cancelled.", e);
            }
            if (stopped.get() || bridge.stopping.get()) throw new IOException("USB setup cancelled.");
            return new WatchdogResult(hidgPath, capabilities);
        }

        private void runIpcLoop() {
            try {
                LocalSocket client = ipcServer.accept();
                if (client.getPeerCredentials().getUid() != 0) {
                    close(client);
                    return;
                }
                ipcSocket = client;
                DataInputStream in = new DataInputStream(client.getInputStream());
                DataOutputStream out = new DataOutputStream(client.getOutputStream());
                if (in.readInt() != MAGIC) throw new IOException("Invalid watchdog client.");
                byte[] token = new byte[32];
                in.readFully(token);
                boolean ok = MessageDigest.isEqual(nonce, token);
                Arrays.fill(token, (byte) 0);
                if (!ok) throw new IOException("Watchdog token mismatch.");

                for (;;) {
                    int msg = in.readUnsignedByte();
                    if (msg == WATCHDOG_PREPARE_FFS) {
                        String fidoMount = in.readUTF();
                        String otpMount = in.readUTF();
                        int caps = bridge.prepareFfsEndpoints(fidoMount, otpMount);
                        out.writeByte(BRIDGE_FFS_READY);
                        out.writeByte(caps);
                        out.flush();
                    } else if (msg == WATCHDOG_READY) {
                        String path = in.readUTF();
                        int caps = in.readUnsignedByte();
                        if (!path.isEmpty() && !path.matches("/dev/hidg[0-9]{1,3}")) {
                            throw new IOException("Invalid USB endpoint.");
                        }
                        hidgPath = path;
                        capabilities = caps;
                        readyReceived = true;
                        ready.countDown();
                    } else if (msg == WATCHDOG_DONE) {
                        restored = true;
                        return;
                    } else if (msg == WATCHDOG_FAILED) {
                        restored = false;
                        return;
                    } else {
                        return;
                    }
                }
            } catch (IOException ignored) {
            } finally {
                close(ipcSocket);
                closeServer(ipcServer);
                ready.countDown();
                done.countDown();
                if (!bridge.stopping.get()) {
                    bridge.reason = readyReceived ? 3 : 1;
                    bridge.stop();
                }
            }
        }

        synchronized void requestStop() {
            if (!stopped.compareAndSet(false, true)) return;
            OutputStream pipe = stdinControl;
            stdinControl = null;
            close(pipe); // EOF means restore, never merely abandon the gadget.
        }

        boolean finish() {
            requestStop();
            try { return done.await(7, TimeUnit.SECONDS) && restored; }
            catch (InterruptedException e) { Thread.currentThread().interrupt(); return false; }
        }
    }

    private static void watchdog(String ipcName, byte[] nonce) throws IOException {
        DataInputStream initial = new DataInputStream(System.in);
        byte[] received = new byte[32];
        if (initial.readInt() != MAGIC) throw new IOException("Invalid watchdog parent.");
        initial.readFully(received);
        boolean authenticated = MessageDigest.isEqual(nonce, received);
        Arrays.fill(received, (byte) 0);
        if (!authenticated) {
            Arrays.fill(nonce, (byte) 0);
            throw new IOException("Invalid watchdog parent.");
        }
        LocalSocket ipc = new LocalSocket();
        ipc.connect(new LocalSocketAddress(ipcName, LocalSocketAddress.Namespace.ABSTRACT));
        if (ipc.getPeerCredentials().getUid() != 0) {
            close(ipc);
            Arrays.fill(nonce, (byte) 0);
            throw new IOException("Unexpected watchdog parent.");
        }
        DataInputStream ipcIn = new DataInputStream(ipc.getInputStream());
        DataOutputStream ipcOut = new DataOutputStream(ipc.getOutputStream());
        ipcOut.writeInt(MAGIC);
        ipcOut.write(nonce);
        ipcOut.flush();
        Arrays.fill(nonce, (byte) 0);

        GadgetOwner owner;
        try {
            owner = GadgetOwner.discover();
        } catch (IOException e) {
            ipcOut.writeByte(WATCHDOG_DONE);
            ipcOut.flush();
            close(ipc);
            return;
        }
        Thread shutdown = new Thread(owner::rollback, "ykdroid-usb-restore");
        Runtime.getRuntime().addShutdownHook(shutdown);
        AtomicBoolean stopped = new AtomicBoolean();
        CountDownLatch armed = new CountDownLatch(1);
        daemon("ykdroid-usb-parent-watchdog", () -> {
            StructPollfd pipe = new StructPollfd();
            pipe.fd = FileDescriptor.in;
            pipe.events = (short) OsConstants.POLLIN;
            byte[] buffer = new byte[32];
            long lastHeartbeat = System.nanoTime();
            armed.countDown();
            try {
                while (!stopped.get()) {
                    if (System.nanoTime() - lastHeartbeat > HEARTBEAT_TIMEOUT_NS) break;
                    pipe.revents = 0;
                    if (Os.poll(new StructPollfd[]{pipe}, 500) == 0) continue;
                    if ((pipe.revents & (OsConstants.POLLERR | OsConstants.POLLHUP | OsConstants.POLLNVAL)) != 0) break;
                    int length = Os.read(FileDescriptor.in, buffer, 0, buffer.length);
                    if (length <= 0) break;
                    for (int i = 0; i < length; i++) {
                        if (buffer[i] != HEARTBEAT) throw new IOException("Invalid watchdog heartbeat.");
                    }
                    lastHeartbeat = System.nanoTime();
                }
            } catch (IOException | ErrnoException ignored) { }
            finally {
                Arrays.fill(buffer, (byte) 0);
                stopped.set(true);
                synchronized (owner) { owner.notifyAll(); }
            }
        }).start();

        try {
            try {
                if (!armed.await(1, TimeUnit.SECONDS)) throw new IOException("USB watchdog did not start.");
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("USB setup cancelled.", e);
            }
            if (stopped.get()) throw new IOException("USB setup cancelled.");
            WatchdogResult result = owner.configure(stopped, ipcIn, ipcOut);
            ipcOut.writeByte(WATCHDOG_READY);
            ipcOut.writeUTF(result.hidgPath);
            ipcOut.writeByte(result.capabilities);
            ipcOut.flush();
            synchronized (owner) {
                while (!stopped.get()) {
                    try { owner.wait(500); }
                    catch (InterruptedException e) { Thread.currentThread().interrupt(); stopped.set(true); }
                }
            }
        } catch (IOException | RuntimeException e) {
            stopped.set(true);
        } finally {
            boolean restored = owner.rollback();
            try {
                ipcOut.writeByte(restored ? WATCHDOG_DONE : WATCHDOG_FAILED);
                ipcOut.flush();
            } catch (IOException ignored) { }
            close(ipc);
            try { Runtime.getRuntime().removeShutdownHook(shutdown); }
            catch (IllegalStateException ignored) { }
        }
    }

    private static final class GadgetOwner {
        final File gadget;
        final File config;
        final File fidoHidFunc;
        final File fidoFfsFunc;
        final File otpFfsFunc;
        final File fidoLink;
        final File otpLink;
        final String originalUdc;
        final String targetUdc;
        final Set<String> previousHidDevices;
        final Map<String, String> savedLinks;
        UsbDescriptorIdentity identity;
        boolean createdFidoHid;
        boolean createdFidoFfs;
        boolean mountedFidoFfs;
        boolean createdOtpFfs;
        boolean mountedOtpFfs;
        boolean removedSavedLinks;
        boolean createdFidoLink;
        boolean createdOtpLink;
        boolean touchedUdc;
        boolean rolledBack;
        boolean restored;

        GadgetOwner(File gadget, File config, String originalUdc, String targetUdc,
                    Set<String> previousHidDevices, Map<String, String> savedLinks) {
            this.gadget = gadget;
            this.config = config;
            this.fidoHidFunc = new File(gadget, "functions/" + FIDO_HID_NAME);
            this.fidoFfsFunc = new File(gadget, "functions/" + FIDO_FFS_NAME);
            this.otpFfsFunc = new File(gadget, "functions/" + OTP_FFS_NAME);
            this.fidoLink = new File(config, FIDO_LINK_NAME);
            this.otpLink = new File(config, OTP_LINK_NAME);
            this.originalUdc = originalUdc;
            this.targetUdc = targetUdc;
            this.previousHidDevices = previousHidDevices;
            this.savedLinks = savedLinks;
        }

        static GadgetOwner discover() throws IOException {
            if (Os.getuid() != 0 || !GADGET_ROOT.isDirectory()) throw new UnsupportedSetup();
            File gadget = findGadget();
            File config = findConfig(gadget);
            String originalUdc = readText(new File(gadget, "UDC"));
            String targetUdc = resolveUdc(originalUdc);

            // Snapshot any existing function symlinks in this config (ADB, MTP, PTP, RNDIS, etc.)
            // so we can expose a clean YubiKey composite layout and restore them on teardown.
            Map<String, String> savedLinks = new LinkedHashMap<>();
            File[] entries = config.listFiles();
            if (entries != null) {
                for (File entry : entries) {
                    if (FIDO_LINK_NAME.equals(entry.getName()) || OTP_LINK_NAME.equals(entry.getName())) continue;
                    if (isSymlinkSafe(entry)) {
                        savedLinks.put(entry.getName(), entry.getCanonicalFile().getAbsolutePath());
                    }
                }
            }
            return new GadgetOwner(gadget, config, originalUdc, targetUdc, hidDevices(), savedLinks);
        }

        private static File findGadget() throws IOException {
            File preferred = new File(GADGET_ROOT, "g1");
            if (isValidGadget(preferred)) return preferred;
            File[] candidates = GADGET_ROOT.listFiles();
            if (candidates != null) {
                Arrays.sort(candidates);
                for (File candidate : candidates) {
                    if (isValidGadget(candidate)) return candidate;
                }
            }
            throw new UnsupportedSetup();
        }

        private static boolean isValidGadget(File dir) {
            return dir.isDirectory() && new File(dir, "configs").isDirectory()
                    && new File(dir, "functions").isDirectory() && new File(dir, "UDC").exists();
        }

        private static File findConfig(File gadget) throws IOException {
            File configsDir = new File(gadget, "configs");
            File b1 = new File(configsDir, "b.1");
            if (b1.isDirectory()) return b1;
            File c1 = new File(configsDir, "c.1");
            if (c1.isDirectory()) return c1;
            File[] configs = configsDir.listFiles();
            if (configs != null) {
                Arrays.sort(configs);
                for (File candidate : configs) {
                    if (candidate.isDirectory()) return candidate;
                }
            }
            throw new UnsupportedSetup();
        }

        private static String resolveUdc(String originalUdc) throws IOException {
            if (originalUdc != null && originalUdc.matches("[A-Za-z0-9_.:-]{1,128}")
                    && new File("/sys/class/udc", originalUdc).exists()) {
                return originalUdc;
            }
            String[] udcs = new File("/sys/class/udc").list();
            if (udcs != null) {
                Arrays.sort(udcs);
                for (String udc : udcs) {
                    if (udc.matches("[A-Za-z0-9_.:-]{1,128}")) return udc;
                }
            }
            throw new UnsupportedSetup();
        }

        synchronized WatchdogResult configure(AtomicBoolean stopped, DataInputStream ipcIn,
                                              DataOutputStream ipcOut) throws IOException {
            if (stopped.get()) throw new IOException("USB setup cancelled.");
            cleanupStaleOwnNodes();

            // 1. Prepare FIDO2 CTAPHID function: prefer f_hid (fast kernel HID), fall back to FunctionFS.
            boolean fidoViaHid = false;
            String fidoMountPath = "";
            if (fidoHidFunc.mkdir()) {
                createdFidoHid = true;
                write(new File(fidoHidFunc, "subclass"), "0".getBytes(StandardCharsets.US_ASCII));
                write(new File(fidoHidFunc, "protocol"), "0".getBytes(StandardCharsets.US_ASCII));
                write(new File(fidoHidFunc, "report_length"), "64".getBytes(StandardCharsets.US_ASCII));
                write(new File(fidoHidFunc, "report_desc"), FunctionFsHidDescriptors.FIDO_REPORT_DESCRIPTOR);
                fidoViaHid = true;
            } else if (fidoFfsFunc.mkdir()) {
                createdFidoFfs = true;
                if (mountFunctionFs("ykfido", FIDO_FFS_MOUNT)) {
                    mountedFidoFfs = true;
                    fidoMountPath = FIDO_FFS_MOUNT.getAbsolutePath();
                } else {
                    throw new UnsupportedSetup();
                }
            } else {
                throw new UnsupportedSetup();
            }

            // 2. Prepare optional YubiKey OTP/HMAC-SHA1 interface via FunctionFS (supports 8-byte Feature Reports).
            String otpMountPath = "";
            if (otpFfsFunc.mkdir()) {
                createdOtpFfs = true;
                if (mountFunctionFs("ykotp", OTP_FFS_MOUNT)) {
                    mountedOtpFfs = true;
                    otpMountPath = OTP_FFS_MOUNT.getAbsolutePath();
                } else {
                    removeQuietly(otpFfsFunc);
                    createdOtpFfs = false;
                }
            }

            // 3. If any FunctionFS endpoint is used, ask Bridge to write descriptors & open ep0 BEFORE binding UDC.
            boolean otpActive = false;
            if (!fidoMountPath.isEmpty() || !otpMountPath.isEmpty()) {
                ipcOut.writeByte(WATCHDOG_PREPARE_FFS);
                ipcOut.writeUTF(fidoMountPath);
                ipcOut.writeUTF(otpMountPath);
                ipcOut.flush();
                if (ipcIn.readUnsignedByte() != BRIDGE_FFS_READY) {
                    throw new IOException("Bridge failed to prepare FunctionFS endpoints.");
                }
                int ffsCaps = ipcIn.readUnsignedByte();
                if (!fidoViaHid && (ffsCaps & CAP_FIDO) == 0) {
                    throw new UnsupportedSetup();
                }
                otpActive = !otpMountPath.isEmpty() && (ffsCaps & CAP_OTP) != 0;
                if (!otpActive && mountedOtpFfs) {
                    unmountQuietly(OTP_FFS_MOUNT);
                    mountedOtpFfs = false;
                    removeQuietly(otpFfsFunc);
                    createdOtpFfs = false;
                }
            }

            if (stopped.get()) throw new IOException("USB setup cancelled.");

            // 4. Snapshot USB descriptors targeting YubiKey 5 OTP+FIDO (0x1050:0x0403) or FIDO-only (0x1050:0x0402).
            String targetProduct = otpActive
                    ? UsbDescriptorIdentity.YUBIKEY_PRODUCT_OTP_FIDO
                    : UsbDescriptorIdentity.YUBIKEY_PRODUCT_FIDO;
            identity = UsbDescriptorIdentity.capture(gadgetStore(),
                    UsbDescriptorIdentity.YUBIKEY_VENDOR, targetProduct, true);

            // 5. Unbind UDC, swap config links cleanly, apply YubiKey descriptors, and rebind UDC.
            touchedUdc = true;
            if (!readText(new File(gadget, "UDC")).isEmpty()) {
                write(new File(gadget, "UDC"), new byte[]{'\n'});
            }
            removedSavedLinks = true;
            for (String linkName : savedLinks.keySet()) {
                File link = new File(config, linkName);
                if (exists(link)) {
                    try { Os.remove(link.getAbsolutePath()); }
                    catch (ErrnoException e) { throw new IOException("Cannot suspend existing USB function.", e); }
                }
            }
            identity.apply();

            if (otpActive) {
                try { Os.symlink(otpFfsFunc.getAbsolutePath(), otpLink.getAbsolutePath()); }
                catch (ErrnoException e) { throw new IOException("Cannot add USB OTP function.", e); }
                createdOtpLink = true;
            }
            File activeFidoFunc = fidoViaHid ? fidoHidFunc : fidoFfsFunc;
            try { Os.symlink(activeFidoFunc.getAbsolutePath(), fidoLink.getAbsolutePath()); }
            catch (ErrnoException e) { throw new IOException("Cannot add USB FIDO function.", e); }
            createdFidoLink = true;

            write(new File(gadget, "UDC"), targetUdc.getBytes(StandardCharsets.US_ASCII));

            String hidgPath = "";
            if (fidoViaHid) {
                long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3);
                while (!stopped.get() && System.nanoTime() < deadline) {
                    String node = findHidgDevice();
                    if (node != null) { hidgPath = node; break; }
                    sleepQuietly(40);
                }
                if (hidgPath.isEmpty()) throw new IOException("USB HID endpoint was not created.");
            }
            int caps = CAP_FIDO | (otpActive ? CAP_OTP : 0);
            return new WatchdogResult(hidgPath, caps);
        }

        private void cleanupStaleOwnNodes() {
            try {
                boolean hadStaleLink = exists(fidoLink) || exists(otpLink);
                if (hadStaleLink) {
                    write(new File(gadget, "UDC"), new byte[]{'\n'});
                    if (exists(fidoLink)) removeQuietly(fidoLink);
                    if (exists(otpLink)) removeQuietly(otpLink);
                }
                if (OTP_FFS_MOUNT.isDirectory()) unmountQuietly(OTP_FFS_MOUNT);
                if (FIDO_FFS_MOUNT.isDirectory()) unmountQuietly(FIDO_FFS_MOUNT);
                if (exists(fidoHidFunc)) removeQuietly(fidoHidFunc);
                if (exists(fidoFfsFunc)) removeQuietly(fidoFfsFunc);
                if (exists(otpFfsFunc)) removeQuietly(otpFfsFunc);
                if (hadStaleLink && originalUdc != null && !originalUdc.isEmpty()) {
                    write(new File(gadget, "UDC"), originalUdc.getBytes(StandardCharsets.US_ASCII));
                }
            } catch (IOException ignored) { }
        }

        private UsbDescriptorIdentity.Store gadgetStore() {
            return new UsbDescriptorIdentity.Store() {
                @Override public String read(String attribute) throws IOException {
                    return readText(new File(gadget, attribute));
                }
                @Override public void write(String attribute, String value) throws IOException {
                    UsbGadgetHelper.write(new File(gadget, attribute), value.getBytes(StandardCharsets.US_ASCII));
                }
                @Override public boolean exists(String attribute) {
                    return new File(gadget, attribute).exists();
                }
            };
        }

        private String findHidgDevice() throws IOException {
            File ownDev = new File(fidoHidFunc, "dev");
            String expected = exists(ownDev) ? readText(ownDev) : null;
            Set<String> current = hidDevices();
            if (expected != null && !expected.isEmpty()) {
                for (String name : current) {
                    File actual = new File("/sys/class/hidg/" + name + "/dev");
                    if (exists(actual) && expected.equals(readText(actual))) {
                        return verifyCharDevice(name);
                    }
                }
            }
            current.removeAll(previousHidDevices);
            if (current.size() == 1) {
                return verifyCharDevice(current.iterator().next());
            }
            return null;
        }

        private String verifyCharDevice(String name) throws IOException {
            File node = new File("/dev", name);
            try {
                StructStat stat = Os.lstat(node.getAbsolutePath());
                if ((stat.st_mode & OsConstants.S_IFMT) != OsConstants.S_IFCHR) {
                    throw new IOException("Invalid HID endpoint.");
                }
            } catch (ErrnoException e) {
                throw new IOException("Cannot inspect HID endpoint.", e);
            }
            return node.getAbsolutePath();
        }

        synchronized boolean rollback() {
            if (rolledBack) return restored;
            boolean success = true;
            try {
                if (touchedUdc && !readText(new File(gadget, "UDC")).isEmpty()) {
                    write(new File(gadget, "UDC"), new byte[]{'\n'});
                }
                if (createdFidoLink && exists(fidoLink)) {
                    try { Os.remove(fidoLink.getAbsolutePath()); }
                    catch (ErrnoException e) { success = false; }
                }
                if (createdOtpLink && exists(otpLink)) {
                    try { Os.remove(otpLink.getAbsolutePath()); }
                    catch (ErrnoException e) { success = false; }
                }
                if (mountedOtpFfs) {
                    unmountQuietly(OTP_FFS_MOUNT);
                    mountedOtpFfs = false;
                }
                if (mountedFidoFfs) {
                    unmountQuietly(FIDO_FFS_MOUNT);
                    mountedFidoFfs = false;
                }
                if (createdFidoHid && exists(fidoHidFunc)) {
                    try { Os.remove(fidoHidFunc.getAbsolutePath()); }
                    catch (ErrnoException e) { success = false; }
                }
                if (createdFidoFfs && exists(fidoFfsFunc)) {
                    try { Os.remove(fidoFfsFunc.getAbsolutePath()); }
                    catch (ErrnoException e) { success = false; }
                }
                if (createdOtpFfs && exists(otpFfsFunc)) {
                    try { Os.remove(otpFfsFunc.getAbsolutePath()); }
                    catch (ErrnoException e) { success = false; }
                }
                if (removedSavedLinks) {
                    for (Map.Entry<String, String> entry : savedLinks.entrySet()) {
                        File link = new File(config, entry.getKey());
                        if (!exists(link)) {
                            try { Os.symlink(entry.getValue(), link.getAbsolutePath()); }
                            catch (ErrnoException e) { success = false; }
                        }
                    }
                }
            } catch (IOException | RuntimeException e) {
                success = false;
            } finally {
                if (identity != null) {
                    try { identity.restore(); }
                    catch (IOException e) { success = false; }
                }
                if (touchedUdc && originalUdc != null && !originalUdc.isEmpty()) {
                    try { write(new File(gadget, "UDC"), originalUdc.getBytes(StandardCharsets.US_ASCII)); }
                    catch (IOException e) { success = false; }
                }
            }
            rolledBack = success;
            restored = success;
            return success;
        }
    }

    private static final class UnsupportedSetup extends IOException { }

    private static boolean mountFunctionFs(String instance, File mountPoint) {
        try {
            if (!mountPoint.isDirectory() && !mountPoint.mkdirs()) return false;
            java.lang.Process proc = new ProcessBuilder("mount", "-t", "functionfs", instance,
                    mountPoint.getAbsolutePath()).redirectErrorStream(true).start();
            drain(proc.getInputStream());
            if (!proc.waitFor(3, TimeUnit.SECONDS) || proc.exitValue() != 0) {
                removeQuietly(mountPoint);
                return false;
            }
            return new File(mountPoint, "ep0").exists();
        } catch (Exception e) {
            removeQuietly(mountPoint);
            return false;
        }
    }

    private static void unmountQuietly(File mountPoint) {
        try {
            java.lang.Process proc = new ProcessBuilder("umount", mountPoint.getAbsolutePath())
                    .redirectErrorStream(true).start();
            drain(proc.getInputStream());
            if (!proc.waitFor(2, TimeUnit.SECONDS) || proc.exitValue() != 0) {
                java.lang.Process lazy = new ProcessBuilder("umount", "-l", mountPoint.getAbsolutePath())
                        .redirectErrorStream(true).start();
                drain(lazy.getInputStream());
                lazy.waitFor(2, TimeUnit.SECONDS);
            }
        } catch (Exception ignored) { }
        removeQuietly(mountPoint);
    }

    private static void removeQuietly(File path) {
        try { Os.remove(path.getAbsolutePath()); }
        catch (ErrnoException ignored) { }
    }

    private static Set<String> hidDevices() throws IOException {
        String[] names = new File("/dev").list();
        if (names == null) throw new IOException("Cannot inspect HID endpoints.");
        Set<String> devices = new HashSet<>();
        for (String name : names) if (name.matches("hidg[0-9]{1,3}")) devices.add(name);
        return devices;
    }

    private static boolean exists(File path) throws IOException {
        try { Os.lstat(path.getAbsolutePath()); return true; }
        catch (ErrnoException e) {
            if (e.errno == OsConstants.ENOENT) return false;
            throw new IOException("Cannot inspect USB setup.", e);
        }
    }

    private static boolean isSymlinkSafe(File path) {
        try { return (Os.lstat(path.getAbsolutePath()).st_mode & OsConstants.S_IFMT) == OsConstants.S_IFLNK; }
        catch (ErrnoException e) { return false; }
    }

    private static void writeFully(FileDescriptor fd, byte[] data) throws ErrnoException, IOException {
        int offset = 0;
        while (offset < data.length) {
            int written = Os.write(fd, data, offset, data.length - offset);
            if (written <= 0) throw new IOException("Short write to FunctionFS ep0.");
            offset += written;
        }
    }

    private static int cloexecFlag() {
        return Build.VERSION.SDK_INT >= 27 ? OsConstants.O_CLOEXEC : 0;
    }

    private static void sleepQuietly(long ms) {
        try { Thread.sleep(ms); }
        catch (InterruptedException e) { Thread.currentThread().interrupt(); }
    }

    private static String readText(File path) throws IOException {
        ByteArrayOutputStream data = new ByteArrayOutputStream();
        try (InputStream input = new FileInputStream(path)) {
            byte[] buffer = new byte[256];
            int length;
            while ((length = input.read(buffer)) != -1) {
                if (data.size() + length > 1024) throw new IOException("Unexpected USB attribute size.");
                data.write(buffer, 0, length);
            }
        }
        return new String(data.toByteArray(), StandardCharsets.US_ASCII).trim();
    }

    private static void write(File path, byte[] bytes) throws IOException {
        try (OutputStream output = new FileOutputStream(path)) { output.write(bytes); }
    }

    private static void closeFd(FileDescriptor descriptor) {
        if (descriptor != null) try { Os.close(descriptor); } catch (ErrnoException ignored) { }
    }

    private static void close(java.io.Closeable closeable) {
        if (closeable != null) try { closeable.close(); } catch (IOException ignored) { }
    }

    private static void closeServer(LocalServerSocket closeable) {
        if (closeable != null) try { closeable.close(); } catch (IOException ignored) { }
    }

    private static Thread daemon(String name, Runnable action) {
        Thread thread = new Thread(action, name);
        thread.setDaemon(true);
        return thread;
    }

    private static void drain(InputStream input) {
        daemon("ykdroid-usb-watchdog-output", () -> {
            byte[] buffer = new byte[256];
            try { while (input.read(buffer) != -1) Arrays.fill(buffer, (byte) 0); }
            catch (IOException ignored) { }
            finally { Arrays.fill(buffer, (byte) 0); close(input); }
        }).start();
    }

    private static byte[] decodeNonce(String text) throws IOException {
        if (!text.matches("[0-9a-f]{64}")) throw new IOException("Invalid USB session token.");
        byte[] nonce = new byte[32];
        for (int i = 0; i < nonce.length; i++) nonce[i] = (byte) Integer.parseInt(text.substring(i * 2, i * 2 + 2), 16);
        return nonce;
    }

    private static int parseUid(String text) throws IOException {
        if (!text.matches("[0-9]{4,9}")) throw new IOException("Invalid USB session owner.");
        try {
            int uid = Integer.parseInt(text);
            if (uid < 10_000) throw new IOException("Invalid USB session owner.");
            return uid;
        } catch (NumberFormatException e) { throw new IOException("Invalid USB session owner.", e); }
    }

    private static String hex(byte[] bytes) {
        StringBuilder text = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) {
            text.append(Character.forDigit((value >>> 4) & 15, 16));
            text.append(Character.forDigit(value & 15, 16));
        }
        return text.toString();
    }
}
