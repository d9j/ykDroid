package net.pp3345.ykdroid.fido.usb;

import net.pp3345.ykdroid.fido.CtapAuthenticator;

import java.io.IOException;
import java.util.Arrays;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * CTAP2 USB HID framing, independent of Android and the USB gadget implementation.
 * The caller supplies monotonic milliseconds and calls {@link #tick(long)} at least every 100 ms.
 * See the FIDO CTAP 2.1 specification, section 11.2.
 */
public final class CtapHidTransport implements AutoCloseable {
    public static final int REPORT_SIZE = 64;
    public static final int MAX_MESSAGE_SIZE = CtapAuthenticator.MAX_MESSAGE_SIZE;
    public static final int MAX_RESPONSE_SIZE = MAX_MESSAGE_SIZE + 1;
    public static final int MAX_CHANNELS = 64;
    public static final long BROADCAST_CHANNEL = 0xffffffffL;
    public static final long FRAGMENT_TIMEOUT_MS = 3000;
    public static final long REQUEST_TIMEOUT_MS = 120000;
    public static final long KEEPALIVE_INTERVAL_MS = 100;

    public static final int PING = 0x01;
    public static final int INIT = 0x06;
    public static final int CBOR = 0x10;
    public static final int CANCEL = 0x11;
    public static final int KEEPALIVE = 0x3b;
    public static final int ERROR = 0x3f;
    public static final int ERR_INVALID_CMD = 0x01;
    public static final int ERR_INVALID_LEN = 0x03;
    public static final int ERR_INVALID_SEQ = 0x04;
    public static final int ERR_MSG_TIMEOUT = 0x05;
    public static final int ERR_CHANNEL_BUSY = 0x06;
    public static final int ERR_INVALID_CHANNEL = 0x0b;
    public static final int ERR_OTHER = 0x7f;
    public static final int STATUS_PROCESSING = 0x01;
    public static final int STATUS_UPNEEDED = 0x02;

    private static final int CTAP_KEEPALIVE_CANCEL = 0x2d;
    private static final int INIT_DATA_SIZE = REPORT_SIZE - 7;
    private static final int CONTINUATION_DATA_SIZE = REPORT_SIZE - 5;
    private final Listener listener;
    private final Map<Long, Long> channels = new LinkedHashMap<>();
    private long nextChannel = 1;
    private long nextTransaction = 1;
    private long sessionChannel;
    private long lastNow;
    private boolean hasTime;
    private boolean closed;
    private Active active;

    /**
     * Callbacks are serialized under the transport monitor and must not block.
     * onRequest may immediately call complete/keepAlive, or enqueue work for another thread.
     * Cancel/reset callbacks must invalidate approval and clear CtapAuthenticator assertion state.
     */
    public interface Listener {
        /** Ownership of this new, padded 64-byte report transfers to the listener. */
        void onReport(byte[] report) throws IOException;

        /**
         * The command is borrowed until this transaction completes or is invalidated, then erased.
         * A worker retaining its own copy must erase that copy and honor onCancelled before signing.
         */
        void onRequest(Transaction transaction, byte[] command);

        /** Called for a dispatched request before cancellation, timeout, resynchronization or close. */
        void onCancelled(Transaction transaction);

        /** Clear any retained CTAP session state, including pending getNextAssertion results. */
        void onSessionReset();
    }

    /** Opaque identity token. A channel can have many transactions; their tokens are never reused. */
    public static final class Transaction {
        private final long id;
        private final long channel;

        private Transaction(long id, long channel) { this.id = id; this.channel = channel; }
        public long getId() { return id; }
        public long getChannel() { return channel; }
    }

    private static final class Active {
        final Transaction transaction;
        final int command;
        final byte[] buffer;
        int position;
        int sequence;
        long lastFragment;
        long startedProcessing;
        long lastKeepalive;
        int keepaliveStatus = STATUS_PROCESSING;
        boolean dispatched;
        boolean responding;

        Active(Transaction transaction, int command, int length, long now) {
            this.transaction = transaction;
            this.command = command;
            buffer = new byte[length];
            lastFragment = now;
        }
    }

    public CtapHidTransport(Listener listener) {
        if (listener == null) throw new IllegalArgumentException("Listener is required.");
        this.listener = listener;
    }

    /** Accept exactly one HID report, without a report-ID prefix. */
    public synchronized void receive(byte[] report, long nowMs) throws IOException {
        if (closed) return;
        if (report == null || report.length != REPORT_SIZE)
            throw new IllegalArgumentException("A HID report must contain exactly 64 bytes.");
        nowMs = advance(nowMs);
        try {
            expire(nowMs);
            long channel = readChannel(report, 0);
            int marker = report[4] & 0xff;
            // A CANCEL on a non-active application channel is ignored, including stale CIDs.
            // Broadcast remains reserved exclusively for INIT.
            if (marker == (CANCEL | 0x80) && channel != BROADCAST_CHANNEL
                    && (active == null || active.transaction.channel != channel)) return;
            if (channel == 0 || (channel != BROADCAST_CHANNEL && !channels.containsKey(channel))) {
                error(channel, ERR_INVALID_CHANNEL);
                return;
            }
            if (channel != BROADCAST_CHANNEL) channels.put(channel, nowMs);
            if ((marker & 0x80) == 0) {
                continuation(channel, marker, report, nowMs);
                return;
            }
            int command = marker & 0x7f;
            int length = ((report[5] & 0xff) << 8) | (report[6] & 0xff);
            if (channel == BROADCAST_CHANNEL && command != INIT) {
                error(channel, ERR_INVALID_CHANNEL);
                return;
            }
            // CANCEL has no response of its own and is ignored outside an active CBOR operation.
            if (command == CANCEL) {
                if (length == 0 && active != null && active.dispatched && !active.responding
                        && active.transaction.channel == channel) {
                    abort();
                    send(channel, CBOR, new byte[]{(byte) CTAP_KEEPALIVE_CANCEL});
                }
                return;
            }
            if (active != null && active.transaction.channel != channel) {
                error(channel, ERR_CHANNEL_BUSY);
                return;
            }
            if (command == INIT) {
                initialize(channel, length, report, nowMs);
                return;
            }
            if (active != null) {
                if (active.dispatched || active.responding) error(channel, ERR_CHANNEL_BUSY);
                else {
                    abort();
                    error(channel, ERR_INVALID_SEQ);
                }
                return;
            }
            if (command != PING && command != CBOR) {
                error(channel, ERR_INVALID_CMD);
                return;
            }
            if (length > MAX_MESSAGE_SIZE || (command == CBOR && length == 0)) {
                error(channel, ERR_INVALID_LEN);
                return;
            }
            if (sessionChannel != channel) resetSession();
            sessionChannel = channel;
            active = new Active(new Transaction(nextTransaction++, channel), command, length, nowMs);
            copyFragment(report, 7, INIT_DATA_SIZE);
            if (active.position == length) dispatch(nowMs);
        } catch (IOException e) {
            close();
            throw e;
        }
    }

    /** Emit keepalives and expire incomplete or stalled requests; keepalives never extend a deadline. */
    public synchronized void tick(long nowMs) throws IOException {
        if (closed) return;
        nowMs = advance(nowMs);
        try {
            expire(nowMs);
            if (active != null && active.dispatched && !active.responding
                    && nowMs - active.lastKeepalive >= KEEPALIVE_INTERVAL_MS)
                emitKeepalive(nowMs);
        } catch (IOException e) {
            close();
            throw e;
        }
    }

    /** Deliver a CTAP status byte followed by any CBOR response. Stale tokens return false. */
    public synchronized boolean complete(Transaction transaction, byte[] response, long nowMs)
            throws IOException {
        if (closed) return false;
        nowMs = advance(nowMs);
        try {
            expire(nowMs);
            if (!isCurrent(transaction)) return false;
            if (response == null || response.length == 0 || response.length > MAX_RESPONSE_SIZE) {
                long channel = transaction.channel;
                abort();
                error(channel, ERR_INVALID_LEN);
                return true;
            }
            Active completed = active;
            completed.responding = true;
            try { send(transaction.channel, CBOR, response); }
            finally {
                if (active == completed) {
                    active = null;
                    Arrays.fill(completed.buffer, (byte) 0);
                }
            }
            return true;
        } catch (IOException e) {
            close();
            throw e;
        }
    }

    /** Change processing/user-presence status, emitting immediately when it changes. */
    public synchronized boolean keepAlive(Transaction transaction, int status, long nowMs)
            throws IOException {
        if (status != STATUS_PROCESSING && status != STATUS_UPNEEDED)
            throw new IllegalArgumentException("Unknown keepalive status.");
        if (closed) return false;
        nowMs = advance(nowMs);
        try {
            expire(nowMs);
            if (!isCurrent(transaction)) return false;
            if (status != active.keepaliveStatus
                    || nowMs - active.lastKeepalive >= KEEPALIVE_INTERVAL_MS) {
                active.keepaliveStatus = status;
                emitKeepalive(nowMs);
            }
            return true;
        } catch (IOException e) {
            close();
            throw e;
        }
    }

    /** Snapshot only; use the timeout-aware overload before dispatching approval or signing. */
    public synchronized boolean isActive(Transaction transaction) {
        return !closed && isCurrent(transaction);
    }

    /** Timeout-aware token check for queued approval/signing work. */
    public synchronized boolean isActive(Transaction transaction, long nowMs) throws IOException {
        if (closed) return false;
        nowMs = advance(nowMs);
        try {
            expire(nowMs);
            return isCurrent(transaction);
        } catch (IOException e) {
            close();
            throw e;
        }
    }

    /** Disconnecting erases all buffered commands and invalidates every token/channel. */
    @Override public synchronized void close() {
        if (closed) return;
        closed = true;
        abort();
        channels.clear();
    }

    private boolean isCurrent(Transaction transaction) {
        return transaction != null && active != null && active.transaction == transaction
                && active.dispatched && !active.responding;
    }

    private long advance(long nowMs) {
        // Callers on different threads can capture their timestamps before acquiring this monitor.
        if (hasTime && nowMs < lastNow) return lastNow;
        hasTime = true;
        lastNow = nowMs;
        return nowMs;
    }

    private void initialize(long channel, int length, byte[] report, long nowMs) throws IOException {
        if (length != 8) {
            error(channel, ERR_INVALID_LEN);
            return;
        }
        if (active != null && active.responding) {
            error(channel, ERR_CHANNEL_BUSY);
            return;
        }
        if (channel == BROADCAST_CHANNEL) {
            if (channels.size() >= MAX_CHANNELS) {
                evictExpiredChannels(nowMs);
            }
            if (channels.size() >= MAX_CHANNELS) {
                error(channel, ERR_CHANNEL_BUSY);
                return;
            }
            channel = nextChannel++;
            channels.put(channel, nowMs);
        } else {
            channels.put(channel, nowMs);
        }
        long responseChannel = readChannel(report, 0);
        abort();
        byte[] response = new byte[17];
        System.arraycopy(report, 7, response, 0, 8);
        writeChannel(response, 8, channel);
        response[12] = 2; // CTAPHID protocol version.
        response[13] = 5; // Firmware version 5.4.3.
        response[14] = 4;
        response[15] = 3;
        response[16] = 0x0c; // CBOR + NMSG; no WINK, LOCK or U2F claims.
        send(responseChannel, INIT, response);
    }

    private void evictExpiredChannels(long nowMs) {
        Iterator<Map.Entry<Long, Long>> iterator = channels.entrySet().iterator();
        while (iterator.hasNext()) {
            Map.Entry<Long, Long> entry = iterator.next();
            long id = entry.getKey();
            if (id == sessionChannel || (active != null && active.transaction.channel == id)) continue;
            if (nowMs - entry.getValue() >= REQUEST_TIMEOUT_MS) iterator.remove();
        }
    }

    private void continuation(long channel, int sequence, byte[] report, long nowMs)
            throws IOException {
        // A stray continuation cannot create a request or disturb another application's request.
        if (active == null || active.transaction.channel != channel
                || active.dispatched || active.responding) return;
        if (sequence != active.sequence) {
            abort();
            error(channel, ERR_INVALID_SEQ);
            return;
        }
        active.sequence++;
        active.lastFragment = nowMs;
        copyFragment(report, 5, CONTINUATION_DATA_SIZE);
        if (active.position == active.buffer.length) dispatch(nowMs);
    }

    private void copyFragment(byte[] report, int offset, int capacity) {
        int amount = Math.min(capacity, active.buffer.length - active.position);
        System.arraycopy(report, offset, active.buffer, active.position, amount);
        active.position += amount;
    }

    private void dispatch(long nowMs) throws IOException {
        Active request = active;
        if (request.command == PING) {
            request.responding = true;
            try { send(request.transaction.channel, PING, request.buffer); }
            finally {
                if (active == request) {
                    active = null;
                    Arrays.fill(request.buffer, (byte) 0);
                }
            }
            return;
        }
        request.dispatched = true;
        request.startedProcessing = nowMs;
        emitKeepalive(nowMs);
        if (closed || active != request) return;
        try { listener.onRequest(request.transaction, request.buffer); }
        catch (RuntimeException e) {
            if (active == request) {
                abort();
                error(request.transaction.channel, ERR_OTHER);
            }
        }
    }

    private void expire(long nowMs) throws IOException {
        if (active == null || active.responding) return;
        long timeout = active.dispatched ? REQUEST_TIMEOUT_MS : FRAGMENT_TIMEOUT_MS;
        long start = active.dispatched ? active.startedProcessing : active.lastFragment;
        if (nowMs - start >= timeout) {
            long channel = active.transaction.channel;
            abort();
            error(channel, ERR_MSG_TIMEOUT);
        }
    }

    private void emitKeepalive(long nowMs) throws IOException {
        active.lastKeepalive = nowMs;
        send(active.transaction.channel, KEEPALIVE, new byte[]{(byte) active.keepaliveStatus});
    }

    private void abort() {
        Active old = active;
        active = null;
        if (old != null) {
            Arrays.fill(old.buffer, (byte) 0);
            if (old.dispatched) listener.onCancelled(old.transaction);
        }
        resetSession();
    }

    private void resetSession() {
        sessionChannel = 0;
        listener.onSessionReset();
    }

    private void error(long channel, int error) throws IOException {
        send(channel, ERROR, new byte[]{(byte) error});
    }

    private void send(long channel, int command, byte[] payload) throws IOException {
        byte[] first = new byte[REPORT_SIZE];
        writeChannel(first, 0, channel);
        first[4] = (byte) (command | 0x80);
        first[5] = (byte) (payload.length >>> 8);
        first[6] = (byte) payload.length;
        int position = Math.min(INIT_DATA_SIZE, payload.length);
        System.arraycopy(payload, 0, first, 7, position);
        listener.onReport(first);
        int sequence = 0;
        while (position < payload.length && !closed) {
            byte[] next = new byte[REPORT_SIZE];
            writeChannel(next, 0, channel);
            next[4] = (byte) sequence++;
            int amount = Math.min(CONTINUATION_DATA_SIZE, payload.length - position);
            System.arraycopy(payload, position, next, 5, amount);
            position += amount;
            listener.onReport(next);
        }
    }

    private static long readChannel(byte[] bytes, int offset) {
        return ((long) (bytes[offset] & 0xff) << 24) | ((long) (bytes[offset + 1] & 0xff) << 16)
                | ((long) (bytes[offset + 2] & 0xff) << 8) | (bytes[offset + 3] & 0xff);
    }

    private static void writeChannel(byte[] bytes, int offset, long channel) {
        bytes[offset] = (byte) (channel >>> 24);
        bytes[offset + 1] = (byte) (channel >>> 16);
        bytes[offset + 2] = (byte) (channel >>> 8);
        bytes[offset + 3] = (byte) channel;
    }
}
