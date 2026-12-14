package net.pp3345.ykdroid.fido.usb;

import android.annotation.TargetApi;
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
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Root app_process entry point. Bridges fixed-size HID reports only: it never
 * opens vaults, interprets CTAP, approves requests, or receives private keys.
 *
 * A separate app_process watchdog owns every configfs mutation. It is armed
 * before creating anything, preserves the existing ADB function, and restores
 * its own changes when the bridge exits, misses heartbeats, or closes stdin.
 * The session uses a temporary prototype descriptor identity so Windows does not
 * reuse the phone's ADB-only driver. The watchdog restores the original IDs.
 * No USB properties, existing links, modes, or policies change.
 */
@TargetApi(33)
public final class UsbGadgetHelper {
    static final int REPORT_SIZE = 64;
    static final int MAGIC = 0x594b5531;
    static final int AUTHENTICATED = 1;
    static final int READY = 2;
    static final int INPUT_REPORT = 3;
    static final int CLOSED = 4;
    static final int HEARTBEAT = 5;
    static final int OUTPUT_REPORT = 6;
    static final int STOP = 7;
    private static final int WATCHDOG_READY = 8;
    private static final int WATCHDOG_DONE = 9;
    private static final int WATCHDOG_FAILED = 10;
    private static final long HEARTBEAT_TIMEOUT_NS = TimeUnit.SECONDS.toNanos(8);
    private static final File GADGET = new File("/config/usb_gadget/g1");
    private static final File CONFIG = new File(GADGET, "configs/b.1");
    private static final File FUNCTION = new File(GADGET, "functions/hid.ykdroid");
    private static final File LINK = new File(CONFIG, "ykdroid.fido");
    // FIDO page f1d0, application usage 01, input usage20/output usage21, no IDs.
    private static final byte[] DESCRIPTOR = {
            0x06, (byte) 0xd0, (byte) 0xf1, 0x09, 0x01, (byte) 0xa1, 0x01,
            0x09, 0x20, 0x15, 0x00, 0x26, (byte) 0xff, 0x00, 0x75, 0x08,
            (byte) 0x95, 0x40, (byte) 0x81, 0x02,
            0x09, 0x21, 0x15, 0x00, 0x26, (byte) 0xff, 0x00, 0x75, 0x08,
            (byte) 0x95, 0x40, (byte) 0x91, 0x02, (byte) 0xc0
    };

    private UsbGadgetHelper() { }

    public static void main(String[] args) {
        if (Build.VERSION.SDK_INT < 33) return;
        if (Os.getuid() != 0) return;
        try {
            if (args.length == 4 && "bridge".equals(args[0]))
                bridge(args[1], decodeNonce(args[2]), parseUid(args[3]));
            else if (args.length == 2 && "watchdog".equals(args[0]))
                watchdog(decodeNonce(args[1]));
        } catch (Exception | LinkageError ignored) {
            // No remote request data or privilege output is written to logcat/stdout.
        }
    }

    static String message(int reason) {
        if (reason == 1) return "Root USB HID setup is unavailable or already in use.";
        if (reason == 3) return "USB connection stopped responding.";
        if (reason == 4) return RootUsbGadget.RESTORE_FAILURE_MESSAGE;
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
            if (session.socket.getPeerCredentials().getUid() != uid)
                throw new IOException("Unexpected bridge owner.");
            session.socket.setSoTimeout(2_000);
            session.output = new DataOutputStream(session.socket.getOutputStream());
            DataInputStream input = new DataInputStream(session.socket.getInputStream());
            session.output.writeInt(MAGIC);
            session.output.write(nonce);
            session.output.flush();
            if (input.readUnsignedByte() != AUTHENTICATED) throw new IOException("Bridge authentication failed.");
            session.socket.setSoTimeout(1_000);
            session.lastClientHeartbeat = System.nanoTime();
            daemon("ykdroid-usb-control", () -> session.readControl(input)).start();
            // Read-only first. The independent watchdog repeats this immediately
            // before mutation and owns the exact nodes it subsequently creates.
            GadgetOwner.preflight();
            session.watchdog = new WatchdogProcess(nonce, session);
            String path = session.watchdog.start();
            session.openHid(path);
            session.output.writeByte(READY);
            session.output.flush();
            session.transfer();
            reason = session.reason;
        } catch (UnsupportedSetup e) { reason = 1; }
        catch (IOException | RuntimeException e) {
            reason = session.stopping.get() ? session.reason : (session.reason == 0 ? 2 : session.reason);
        }
        finally {
            session.stop();
            closeFd(session.hid);
            if (session.watchdog != null && !session.watchdog.finish()) reason = 4;
            try {
                if (session.output != null) {
                    session.output.writeByte(CLOSED);
                    session.output.writeByte(reason);
                    session.output.flush();
                }
            } catch (IOException ignored) { }
            close(session.socket);
            session.eraseQueue();
            Arrays.fill(nonce, (byte) 0);
            try { Runtime.getRuntime().removeShutdownHook(shutdown); }
            catch (IllegalStateException ignored) { }
        }
    }

    private static final class Bridge {
        final AtomicBoolean stopping = new AtomicBoolean();
        final ArrayBlockingQueue<byte[]> pending = new ArrayBlockingQueue<>(128);
        volatile long lastClientHeartbeat;
        volatile int reason;
        LocalSocket socket;
        DataOutputStream output;
        FileDescriptor hid;
        WatchdogProcess watchdog;

        void readControl(DataInputStream input) {
            StructPollfd control = new StructPollfd();
            control.fd = socket.getFileDescriptor();
            control.events = (short) OsConstants.POLLIN;
            try {
                while (!stopping.get()) {
                    if (expired()) { reason = 3; break; }
                    // LocalSocket's native idle timeout throws a generic IOException,
                    // not SocketTimeoutException. Poll first so normal heartbeat jitter
                    // cannot end the session. The socket timeout still bounds partial frames.
                    control.revents = 0;
                    try {
                        if (Os.poll(new StructPollfd[]{control}, 1_000) == 0) continue;
                    } catch (ErrnoException error) {
                        if (error.errno == OsConstants.EINTR) continue;
                        throw error;
                    }
                    if ((control.revents & (OsConstants.POLLERR | OsConstants.POLLHUP | OsConstants.POLLNVAL)) != 0)
                        break;
                    if ((control.revents & OsConstants.POLLIN) == 0) continue;
                    int type = input.readUnsignedByte();
                    if (type == HEARTBEAT) lastClientHeartbeat = System.nanoTime();
                    else if (type == OUTPUT_REPORT) {
                        byte[] report = new byte[REPORT_SIZE];
                        input.readFully(report);
                        if (!pending.offer(report)) {
                            Arrays.fill(report, (byte) 0);
                            reason = 3;
                            break;
                        }
                    } else if (type == STOP) break;
                    else { reason = 2; break; }
                }
            } catch (IOException | ErrnoException e) { if (!stopping.get()) reason = 2; }
            finally { stop(); }
        }

        boolean expired() { return System.nanoTime() - lastClientHeartbeat > HEARTBEAT_TIMEOUT_NS; }

        void stop() {
            stopping.set(true);
            closeHid();
            // Closing the watchdog pipe is safe from any thread and activates
            // rollback even if HID/socket I/O is currently blocked.
            WatchdogProcess guardian = watchdog;
            if (guardian != null) guardian.requestStop();
        }

        synchronized void closeHid() {
            FileDescriptor descriptor = hid;
            hid = null;
            closeFd(descriptor);
        }

        synchronized void openHid(String path) throws IOException {
            if (stopping.get()) throw new IOException("USB setup was cancelled.");
            try { hid = Os.open(path, OsConstants.O_RDWR | OsConstants.O_NONBLOCK | OsConstants.O_CLOEXEC, 0); }
            catch (ErrnoException e) { throw new IOException("Cannot open the USB HID endpoint.", e); }
        }

        void transfer() throws IOException {
            StructPollfd poll = new StructPollfd();
            FileDescriptor descriptor = hid;
            if (descriptor == null) return;
            poll.fd = descriptor;
            byte[] incoming = new byte[REPORT_SIZE];
            byte[] outgoing = null;
            try {
                while (!stopping.get()) {
                    if (expired()) { reason = 3; break; }
                    if (outgoing == null) outgoing = pending.poll();
                    poll.events = (short) (OsConstants.POLLIN | (outgoing == null ? 0 : OsConstants.POLLOUT));
                    poll.revents = 0;
                    try {
                        if (Os.poll(new StructPollfd[]{poll}, 100) == 0) continue;
                        if ((poll.revents & (OsConstants.POLLERR | OsConstants.POLLHUP | OsConstants.POLLNVAL)) != 0) {
                            if (stopping.get()) break;
                            reason = 5;
                            throw new IOException("USB HID endpoint disconnected.");
                        }
                        if ((poll.revents & OsConstants.POLLIN) != 0) {
                            int count = Os.read(descriptor, incoming, 0, REPORT_SIZE);
                            if (count != REPORT_SIZE) {
                                if (stopping.get()) break;
                                reason = 6;
                                throw new IOException("Incomplete USB HID report.");
                            }
                            output.writeByte(INPUT_REPORT);
                            output.write(incoming);
                            output.flush();
                            Arrays.fill(incoming, (byte) 0);
                        }
                        if (outgoing != null && (poll.revents & OsConstants.POLLOUT) != 0) {
                            int count = Os.write(descriptor, outgoing, 0, REPORT_SIZE);
                            if (count != REPORT_SIZE) {
                                if (stopping.get()) break;
                                reason = 7;
                                throw new IOException("Incomplete USB HID write.");
                            }
                            Arrays.fill(outgoing, (byte) 0);
                            outgoing = null;
                        }
                    } catch (ErrnoException e) {
                        if (e.errno != OsConstants.EAGAIN && e.errno != OsConstants.EINTR) {
                            if (stopping.get()) break;
                            reason = 8;
                            if (BuildConfig.DEBUG) android.util.Log.d("ykDroidUsb", "HID syscall errno=" + e.errno);
                            throw new IOException("USB HID transfer failed.", e);
                        }
                    }
                }
            } finally {
                Arrays.fill(incoming, (byte) 0);
                if (outgoing != null) Arrays.fill(outgoing, (byte) 0);
            }
        }

        void eraseQueue() {
            byte[] report;
            while ((report = pending.poll()) != null) Arrays.fill(report, (byte) 0);
        }
    }

    /** Separate root process: stdin EOF survives destruction of its parent. */
    private static final class WatchdogProcess {
        final byte[] nonce;
        final Bridge bridge;
        final AtomicBoolean stopped = new AtomicBoolean();
        final CountDownLatch ready = new CountDownLatch(1);
        final CountDownLatch done = new CountDownLatch(1);
        volatile String device;
        volatile boolean restored;
        volatile java.lang.Process process;
        volatile OutputStream control;

        WatchdogProcess(byte[] nonce, Bridge bridge) { this.nonce = nonce; this.bridge = bridge; }

        String start() throws IOException {
            String classPath = System.getenv("CLASSPATH");
            if (classPath == null || !new File(classPath).isFile()) throw new IOException("Missing helper APK.");
            ProcessBuilder launcher = new ProcessBuilder("/system/bin/app_process64", "/system/bin",
                    "--nice-name=ykdroid-usb-watchdog", UsbGadgetHelper.class.getName(), "watchdog", hex(nonce));
            launcher.environment().put("CLASSPATH", classPath);
            synchronized (this) {
                if (stopped.get() || bridge.stopping.get()) throw new IOException("USB setup cancelled.");
                process = launcher.start();
                control = process.getOutputStream();
                DataOutputStream header = new DataOutputStream(control);
                header.writeInt(MAGIC);
                header.write(nonce);
                header.flush();
            }
            drain(process.getErrorStream());
            daemon("ykdroid-usb-watchdog-result", () -> {
                try {
                    DataInputStream result = new DataInputStream(process.getInputStream());
                    int first = result.readUnsignedByte();
                    if (first != WATCHDOG_READY) {
                        restored = first == WATCHDOG_DONE;
                        return;
                    }
                    String path = result.readUTF();
                    if (!path.matches("/dev/hidg[0-9]{1,3}")) throw new IOException("Invalid USB endpoint.");
                    device = path;
                    ready.countDown();
                    restored = result.readUnsignedByte() == WATCHDOG_DONE;
                } catch (IOException ignored) { }
                finally {
                    ready.countDown(); done.countDown();
                    if (!bridge.stopping.get()) { bridge.reason = device == null ? 2 : 3; bridge.stop(); }
                }
            }).start();
            daemon("ykdroid-usb-watchdog-heartbeat", () -> {
                try {
                    while (!stopped.get() && !bridge.stopping.get() && !bridge.expired()) {
                        synchronized (this) {
                            if (control == null) break;
                            control.write(HEARTBEAT);
                            control.flush();
                        }
                        Thread.sleep(1_000);
                    }
                } catch (IOException | InterruptedException e) {
                    if (!bridge.stopping.get()) bridge.reason = 3;
                } finally { requestStop(); }
            }).start();
            try {
                if (!ready.await(6, TimeUnit.SECONDS) || device == null)
                    throw new IOException("USB watchdog setup failed.");
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IOException("USB setup cancelled.", e);
            }
            if (stopped.get() || bridge.stopping.get()) throw new IOException("USB setup cancelled.");
            return device;
        }

        synchronized void requestStop() {
            if (!stopped.compareAndSet(false, true)) return;
            OutputStream pipe = control;
            control = null;
            close(pipe); // EOF means restore, never merely abandon the gadget.
        }

        boolean finish() {
            requestStop();
            try { return done.await(7, TimeUnit.SECONDS) && restored; }
            catch (InterruptedException e) { Thread.currentThread().interrupt(); return false; }
            // Do not SIGKILL the watchdog: it must finish restoring USB.
        }
    }

    private static void watchdog(byte[] nonce) throws IOException {
        DataInputStream initial = new DataInputStream(System.in);
        byte[] received = new byte[32];
        if (initial.readInt() != MAGIC) throw new IOException("Invalid watchdog parent.");
        initial.readFully(received);
        boolean authenticated = MessageDigest.isEqual(nonce, received);
        Arrays.fill(received, (byte) 0);
        Arrays.fill(nonce, (byte) 0);
        if (!authenticated) throw new IOException("Invalid watchdog parent.");
        GadgetOwner owner;
        try { owner = GadgetOwner.preflight(); }
        catch (IOException e) {
            // Preflight is read-only, so there is no configuration to restore.
            System.out.write(WATCHDOG_DONE);
            System.out.flush();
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
        DataOutputStream result = new DataOutputStream(System.out);
        try {
            try {
                if (!armed.await(1, TimeUnit.SECONDS)) throw new IOException("USB watchdog did not start.");
            } catch (InterruptedException e) { Thread.currentThread().interrupt(); throw new IOException("USB setup cancelled.", e); }
            if (stopped.get()) throw new IOException("USB setup cancelled.");
            String path = owner.configure(stopped);
            result.writeByte(WATCHDOG_READY);
            result.writeUTF(path);
            result.flush();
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
            result.writeByte(restored ? WATCHDOG_DONE : WATCHDOG_FAILED);
            result.flush();
            try { Runtime.getRuntime().removeShutdownHook(shutdown); }
            catch (IllegalStateException ignored) { }
        }
    }

    private static final class GadgetOwner {
        final String originalUdc;
        final Set<String> previousDevices;
        final UsbDescriptorIdentity identity;
        boolean createdFunction;
        boolean createdLink;
        boolean touchedUdc;
        boolean rolledBack;
        boolean restored;

        GadgetOwner(String udc, Set<String> devices, UsbDescriptorIdentity identity) {
            originalUdc = udc;
            previousDevices = devices;
            this.identity = identity;
        }

        static GadgetOwner preflight() throws IOException {
            if (Os.getuid() != 0 || !GADGET.isDirectory() || !CONFIG.isDirectory()) throw new UnsupportedSetup();
            if (exists(FUNCTION) || exists(LINK)) throw new UnsupportedSetup();
            verifyNoOtherHid(false);
            // Restrict this implementation to the verified Mi9 composite layout.
            if (!"0x00".equals(readText(new File(GADGET, "bDeviceClass")))) throw new UnsupportedSetup();
            File adbLink = new File(CONFIG, "f1");
            if (!isSymlink(adbLink) || !adbLink.getCanonicalFile().equals(new File(GADGET, "functions/ffs.adb").getCanonicalFile()))
                throw new UnsupportedSetup();
            File[] configs = new File(GADGET, "configs").listFiles();
            if (configs == null || configs.length != 1 || !configs[0].equals(CONFIG)) throw new UnsupportedSetup();
            String udc = readText(new File(GADGET, "UDC"));
            if (!udc.matches("[A-Za-z0-9_.:-]{1,128}") || !new File("/sys/class/udc", udc).exists())
                throw new UnsupportedSetup();
            UsbDescriptorIdentity identity = UsbDescriptorIdentity.capture(new UsbDescriptorIdentity.Store() {
                @Override public String read(String attribute) throws IOException {
                    return readText(new File(GADGET, attribute));
                }
                @Override public void write(String attribute, String value) throws IOException {
                    UsbGadgetHelper.write(new File(GADGET, attribute), value.getBytes(StandardCharsets.US_ASCII));
                }
            });
            return new GadgetOwner(udc, hidDevices(), identity);
        }

        synchronized String configure(AtomicBoolean stopped) throws IOException {
            if (stopped.get() || exists(FUNCTION) || exists(LINK)
                    || !originalUdc.equals(readText(new File(GADGET, "UDC")))) throw new IOException("USB setup changed.");
            identity.verifyUnchanged();
            if (!FUNCTION.mkdir()) throw new IOException("USB HID function is unavailable.");
            createdFunction = true;
            write(new File(FUNCTION, "subclass"), "0".getBytes(StandardCharsets.US_ASCII));
            write(new File(FUNCTION, "protocol"), "0".getBytes(StandardCharsets.US_ASCII));
            write(new File(FUNCTION, "report_length"), "64".getBytes(StandardCharsets.US_ASCII));
            write(new File(FUNCTION, "report_desc"), DESCRIPTOR);
            if (stopped.get()) throw new IOException("USB setup cancelled.");
            touchedUdc = true;
            write(new File(GADGET, "UDC"), new byte[]{'\n'});
            identity.apply();
            try { Os.symlink(FUNCTION.getAbsolutePath(), LINK.getAbsolutePath()); }
            catch (ErrnoException e) { throw new IOException("Cannot add USB HID function.", e); }
            createdLink = true;
            write(new File(GADGET, "UDC"), originalUdc.getBytes(StandardCharsets.US_ASCII));
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3);
            while (!stopped.get() && System.nanoTime() < deadline) {
                String node = findDevice();
                if (node != null) return node;
                try { Thread.sleep(40); }
                catch (InterruptedException e) { Thread.currentThread().interrupt(); throw new IOException("USB setup cancelled.", e); }
            }
            throw new IOException("USB HID endpoint was not created.");
        }

        private String findDevice() throws IOException {
            verifyNoOtherHid(true);
            Set<String> current = hidDevices();
            current.removeAll(previousDevices);
            if (current.size() != 1) return null;
            String name = current.iterator().next();
            File ownDev = new File(FUNCTION, "dev");
            if (exists(ownDev)) {
                String expected = readText(ownDev);
                File actual = new File("/sys/class/hidg/" + name + "/dev");
                if (!exists(actual) || !expected.equals(readText(actual))) return null;
            }
            File node = new File("/dev", name);
            try {
                StructStat stat = Os.lstat(node.getAbsolutePath());
                if ((stat.st_mode & OsConstants.S_IFMT) != OsConstants.S_IFCHR) throw new IOException("Invalid HID endpoint.");
            } catch (ErrnoException e) { throw new IOException("Cannot inspect HID endpoint.", e); }
            return node.getAbsolutePath();
        }

        synchronized boolean rollback() {
            if (rolledBack) return restored;
            boolean success = true;
            boolean mayRebind = false;
            try {
                // Validate ownership before even temporarily unbinding a gadget.
                if (createdLink && exists(LINK)
                        && (!isSymlink(LINK) || !LINK.getCanonicalFile().equals(FUNCTION.getCanonicalFile())))
                    throw new IOException("Owned USB link changed outside this session.");
                if (touchedUdc) {
                    identity.verifyOwned();
                    String currentUdc = readText(new File(GADGET, "UDC"));
                    if (!currentUdc.isEmpty() && !originalUdc.equals(currentUdc))
                        throw new IOException("USB controller changed outside this session.");
                    write(new File(GADGET, "UDC"), new byte[]{'\n'});
                    mayRebind = true;
                }
                if (createdLink && exists(LINK)) {
                    try { Os.remove(LINK.getAbsolutePath()); }
                    catch (ErrnoException e) { throw new IOException("Cannot remove owned HID link.", e); }
                }
                if (createdFunction && exists(FUNCTION)) {
                    // Configfs rmdir removes this function's virtual attributes.
                    try { Os.remove(FUNCTION.getAbsolutePath()); }
                    catch (ErrnoException e) { throw new IOException("Cannot remove owned HID function.", e); }
                }
            } catch (IOException | RuntimeException e) { success = false; }
            finally {
                if (mayRebind) {
                    try { identity.restore(); }
                    catch (IOException e) { success = false; }
                    try { write(new File(GADGET, "UDC"), originalUdc.getBytes(StandardCharsets.US_ASCII)); }
                    catch (IOException e) { success = false; }
                }
            }
            rolledBack = success;
            restored = success;
            return success;
        }
    }

    private static final class UnsupportedSetup extends IOException { }

    private static void verifyNoOtherHid(boolean ownAllowed) throws IOException {
        File[] gadgets = GADGET.getParentFile().listFiles();
        if (gadgets == null) throw new UnsupportedSetup();
        for (File gadget : gadgets) {
            File[] functions = new File(gadget, "functions").listFiles();
            if (functions == null) throw new UnsupportedSetup();
            for (File function : functions) {
                if (function.getName().startsWith("hid.") && (!ownAllowed || !function.equals(FUNCTION)))
                    throw new UnsupportedSetup();
            }
        }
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

    private static boolean isSymlink(File path) throws IOException {
        try { return (Os.lstat(path.getAbsolutePath()).st_mode & OsConstants.S_IFMT) == OsConstants.S_IFLNK; }
        catch (ErrnoException e) { throw new IOException("Cannot inspect USB setup link.", e); }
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
