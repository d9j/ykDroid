package net.pp3345.ykdroid.fido.usb;

import org.junit.Before;
import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static net.pp3345.ykdroid.fido.usb.CtapHidTransport.*;
import static org.junit.Assert.*;

public class CtapHidTransportTest {
    private Recorder recorder;
    private CtapHidTransport transport;
    private long channel;
    private long now;

    @Before public void setUp() throws IOException {
        recorder = new Recorder();
        transport = new CtapHidTransport(recorder);
        channel = allocate();
        recorder.clear();
    }

    @Test public void initEchoesNonceAllocatesUniqueChannelsAndOnlyClaimsImplementedCapabilities()
            throws IOException {
        byte[] nonce = new byte[]{-1, 0, 1, 2, 3, 4, 5, 6};
        transport.receive(initial(BROADCAST_CHANNEL, INIT, nonce, nonce.length), now);
        byte[] response = decode(BROADCAST_CHANNEL, INIT, recorder.reports);
        assertEquals(17, response.length);
        assertArrayEquals(nonce, Arrays.copyOf(response, 8));
        long allocated = cid(response, 8);
        assertNotEquals(channel, allocated);
        assertNotEquals(0, allocated);
        assertNotEquals(BROADCAST_CHANNEL, allocated);
        assertEquals(2, response[12]);
        assertEquals(0x0c, response[16]);
    }

    @Test public void pingRoundTripsAtAllFragmentBoundariesAndIgnoresIncomingPadding()
            throws IOException {
        for (int length : new int[]{0, 1, 56, 57, 58, 115, 116, 117, MAX_MESSAGE_SIZE}) {
            recorder.clear();
            byte[] data = patterned(length);
            deliver(channel, PING, data);
            assertArrayEquals(data, decode(channel, PING, recorder.reports));
            assertTrue(recorder.requests.isEmpty());
        }
    }

    @Test public void cborAssemblesOnceWithoutPaddingAndResponseUsesCorrectReportFraming()
            throws IOException {
        byte[] command = patterned(180);
        List<byte[]> frames = frames(channel, CBOR, command);
        for (int i = 0; i < frames.size() - 1; i++) {
            transport.receive(frames.get(i), now);
            assertTrue(recorder.requests.isEmpty());
            assertTrue(recorder.reports.isEmpty());
        }
        transport.receive(frames.get(frames.size() - 1), now);
        assertEquals(1, recorder.requests.size());
        assertArrayEquals(command, recorder.borrowedCommands.get(0));
        assertEquals(channel, request().getChannel());
        assertKeepalive(STATUS_PROCESSING);
        recorder.reports.clear();
        byte[] response = patterned(MAX_RESPONSE_SIZE);
        assertTrue(transport.complete(request(), response, now));
        assertArrayEquals(response, decode(channel, CBOR, recorder.reports));
        assertArrayEquals(new byte[command.length], recorder.borrowedCommands.get(0));
        assertArrayEquals(patterned(MAX_RESPONSE_SIZE), response); // Caller owns response bytes.
    }

    @Test public void everyPaddedResponseByteIsZero() throws IOException {
        for (int length : new int[]{0, 1, 57, 58, 116, 117}) {
            recorder.clear();
            deliver(channel, PING, patterned(length));
            decode(channel, PING, recorder.reports); // The independent decoder checks padding.
        }
    }

    @Test public void maximumAdvertisedCborCommandIsForwardedWithoutTruncation() throws IOException {
        byte[] command = patterned(MAX_MESSAGE_SIZE);
        deliver(channel, CBOR, command);
        assertEquals(1, recorder.requests.size());
        assertArrayEquals(command, recorder.borrowedCommands.get(0));
        assertKeepalive(STATUS_PROCESSING);
    }

    @Test public void reservedUnknownAndBroadcastChannelsCannotExecuteRequests() throws IOException {
        for (long cid : new long[]{0, 0x87654321L, BROADCAST_CHANNEL}) {
            recorder.clear();
            transport.receive(initial(cid, CBOR, new byte[]{4}, 1), now);
            assertError(cid, ERR_INVALID_CHANNEL);
            assertTrue(recorder.requests.isEmpty());
        }
        recorder.clear();
        transport.receive(initial(BROADCAST_CHANNEL, PING, new byte[0], 0), now);
        assertError(BROADCAST_CHANNEL, ERR_INVALID_CHANNEL);
    }

    @Test public void rejectsU2fWinkLockAndDeviceResponseCommands() throws IOException {
        for (int command : new int[]{0x03, 0x04, 0x08, KEEPALIVE, ERROR, 0x7f}) {
            recorder.clear();
            transport.receive(initial(channel, command, new byte[0], 0), now);
            assertError(channel, ERR_INVALID_CMD);
        }
    }

    @Test public void rejectsEmptyCborOversizedRequestsAndWrongInitLength() throws IOException {
        for (int length : new int[]{0, MAX_MESSAGE_SIZE + 1, 65535}) {
            recorder.clear();
            transport.receive(initial(channel, CBOR, new byte[0], length), now);
            assertError(channel, ERR_INVALID_LEN);
        }
        recorder.clear();
        transport.receive(initial(channel, INIT, new byte[7], 7), now);
        assertError(channel, ERR_INVALID_LEN);
        assertTrue(recorder.requests.isEmpty());
    }

    @Test public void channelAllocationIsBoundedWithoutReusingOldChannels() throws IOException {
        for (int i = 1; i < MAX_CHANNELS; i++) assertNotEquals(channel, allocate());
        recorder.clear();
        transport.receive(initial(BROADCAST_CHANNEL, INIT, new byte[8], 8), now);
        assertError(BROADCAST_CHANNEL, ERR_CHANNEL_BUSY);
        recorder.clear();
        deliver(channel, PING, new byte[]{42});
        assertArrayEquals(new byte[]{42}, decode(channel, PING, recorder.reports));
    }

    @Test public void expiredIdleChannelsAreEvictedWhenTableIsFull() throws IOException {
        for (int i = 1; i < MAX_CHANNELS; i++) allocate();
        now += REQUEST_TIMEOUT_MS;
        long fresh = allocate();
        assertNotEquals(0, fresh);
        assertNotEquals(BROADCAST_CHANNEL, fresh);
        recorder.clear();
        deliver(fresh, PING, new byte[]{7});
        assertArrayEquals(new byte[]{7}, decode(fresh, PING, recorder.reports));
    }

    @Test public void interleavedDifferentChannelCannotReplaceOrAppendToAssembly() throws IOException {
        long other = allocate();
        recorder.clear();
        byte[] command = patterned(130);
        List<byte[]> pending = frames(channel, CBOR, command);
        transport.receive(pending.get(0), now);
        transport.receive(initial(other, CBOR, new byte[]{4}, 1), now);
        assertError(other, ERR_CHANNEL_BUSY);
        recorder.reports.clear();
        transport.receive(continuation(other, 0, new byte[]{-1}), now);
        assertTrue(recorder.reports.isEmpty());
        for (int i = 1; i < pending.size(); i++) transport.receive(pending.get(i), now);
        assertEquals(1, recorder.requests.size());
        assertArrayEquals(command, recorder.borrowedCommands.get(0));
    }

    @Test public void differentChannelAndBroadcastInitCannotInterruptProcessing() throws IOException {
        long other = allocate();
        recorder.clear();
        deliver(channel, CBOR, new byte[]{4});
        Transaction pending = request();
        recorder.reports.clear();
        transport.receive(initial(other, INIT, new byte[8], 8), now);
        assertError(other, ERR_CHANNEL_BUSY);
        recorder.reports.clear();
        transport.receive(initial(BROADCAST_CHANNEL, INIT, new byte[8], 8), now);
        assertError(BROADCAST_CHANNEL, ERR_CHANNEL_BUSY);
        assertTrue(transport.isActive(pending, now));
        assertTrue(recorder.cancelled.isEmpty());
    }

    @Test public void sameChannelNewRequestCannotReplaceAnOperationAwaitingConsent() throws IOException {
        deliver(channel, CBOR, new byte[]{1, 2, 3});
        Transaction pending = request();
        recorder.reports.clear();
        deliver(channel, CBOR, new byte[]{4});
        assertError(channel, ERR_CHANNEL_BUSY);
        assertTrue(transport.isActive(pending, now));
        assertEquals(1, recorder.requests.size());
    }

    @Test public void wrongOrRepeatedSequenceAbortsAndNextRequestStartsClean() throws IOException {
        List<byte[]> pending = frames(channel, CBOR, patterned(180));
        transport.receive(pending.get(0), now);
        transport.receive(pending.get(1), now);
        transport.receive(pending.get(1), now); // Sequence 0 repeated, sequence 1 expected.
        assertError(channel, ERR_INVALID_SEQ);
        assertTrue(recorder.requests.isEmpty());
        recorder.reports.clear();
        transport.receive(pending.get(2), now); // Cannot revive the aborted request.
        assertTrue(recorder.reports.isEmpty());
        deliver(channel, CBOR, new byte[]{4});
        assertArrayEquals(new byte[]{4}, recorder.borrowedCommands.get(0));
    }

    @Test public void initialPacketDuringAssemblyAbortsWithSequenceError() throws IOException {
        transport.receive(frames(channel, CBOR, patterned(100)).get(0), now);
        transport.receive(initial(channel, PING, new byte[0], 0), now);
        assertError(channel, ERR_INVALID_SEQ);
        assertTrue(recorder.requests.isEmpty());
    }

    @Test public void spuriousContinuationCannotStartARequest() throws IOException {
        transport.receive(continuation(channel, 127, patterned(59)), now);
        assertTrue(recorder.requests.isEmpty());
        assertTrue(recorder.reports.isEmpty());
    }

    @Test public void cancelRepliesToPendingCborOnlyAndErasesBorrowedRequest() throws IOException {
        deliver(channel, CBOR, new byte[]{1, 2, 3});
        Transaction pending = request();
        recorder.reports.clear();
        transport.receive(initial(channel, CANCEL, new byte[0], 0), now);
        transport.receive(initial(0x87654321L, CANCEL, new byte[0], 0), now);
        assertArrayEquals(new byte[]{0x2d}, decode(channel, CBOR, recorder.reports));
        assertEquals(Arrays.asList(pending), recorder.cancelled);
        assertArrayEquals(new byte[3], recorder.borrowedCommands.get(0));
        assertFalse(transport.complete(pending, new byte[]{0}, now));
        assertFalse(transport.isActive(pending, now));
    }

    @Test public void cancelOnIdleDifferentChannelOrIncompleteRequestIsIgnored() throws IOException {
        long other = allocate();
        recorder.clear();
        transport.receive(initial(channel, CANCEL, new byte[0], 0), now);
        List<byte[]> frames = frames(channel, CBOR, patterned(58));
        transport.receive(frames.get(0), now);
        transport.receive(initial(channel, CANCEL, new byte[0], 0), now);
        transport.receive(initial(other, CANCEL, new byte[0], 0), now);
        assertTrue(recorder.reports.isEmpty());
        transport.receive(frames.get(1), now);
        assertEquals(1, recorder.requests.size());
        recorder.reports.clear();
        transport.receive(initial(other, CANCEL, new byte[0], 0), now);
        assertTrue(recorder.reports.isEmpty());
        assertTrue(transport.isActive(request(), now));
    }

    @Test public void allocatedInitResynchronizesPendingWorkAndEchoesExistingChannel() throws IOException {
        deliver(channel, CBOR, patterned(80));
        Transaction old = request();
        recorder.reports.clear();
        byte[] nonce = patterned(8);
        transport.receive(initial(channel, INIT, nonce, 8), now);
        byte[] initialized = decode(channel, INIT, recorder.reports);
        assertArrayEquals(nonce, Arrays.copyOf(initialized, 8));
        assertEquals(channel, cid(initialized, 8));
        assertEquals(Arrays.asList(old), recorder.cancelled);
        assertFalse(transport.complete(old, new byte[]{0}, now));
        assertArrayEquals(new byte[80], recorder.borrowedCommands.get(0));
        recorder.reports.clear();
        deliver(channel, CBOR, new byte[]{4});
        assertNotSame(old, recorder.requests.get(1));
        assertTrue(recorder.requests.get(1).getId() > old.getId());
    }

    @Test public void resynchronizationFlushesIncompleteFragments() throws IOException {
        List<byte[]> frames = frames(channel, CBOR, patterned(100));
        transport.receive(frames.get(0), now);
        transport.receive(initial(channel, INIT, new byte[8], 8), now);
        recorder.reports.clear();
        transport.receive(frames.get(1), now);
        assertTrue(recorder.reports.isEmpty());
        assertTrue(recorder.requests.isEmpty());
        deliver(channel, CBOR, new byte[]{4});
        assertArrayEquals(new byte[]{4}, recorder.borrowedCommands.get(0));
    }

    @Test public void delayedCompletionCannotAnswerACancelledOrNewTransaction() throws IOException {
        deliver(channel, CBOR, new byte[]{1});
        Transaction old = request();
        transport.receive(initial(channel, CANCEL, new byte[0], 0), now);
        deliver(channel, CBOR, new byte[]{2});
        Transaction current = recorder.requests.get(1);
        recorder.reports.clear();
        assertFalse(transport.complete(old, new byte[]{0, 99}, now));
        assertFalse(transport.keepAlive(old, STATUS_UPNEEDED, now));
        assertTrue(recorder.reports.isEmpty());
        assertTrue(transport.isActive(current, now));
        assertTrue(transport.complete(current, new byte[]{0, 22}, now));
        assertArrayEquals(new byte[]{0, 22}, decode(channel, CBOR, recorder.reports));
    }

    @Test public void lateWorkerCannotCompleteAfterAnotherThreadCancels() throws Exception {
        deliver(channel, CBOR, new byte[]{1});
        Transaction pending = request();
        CountDownLatch ready = new CountDownLatch(1);
        CountDownLatch released = new CountDownLatch(1);
        AtomicBoolean accepted = new AtomicBoolean(true);
        Thread worker = new Thread(() -> {
            ready.countDown();
            try {
                if (!released.await(2, TimeUnit.SECONDS)) return;
                accepted.set(transport.complete(pending, new byte[]{0}, 1));
            } catch (IOException | InterruptedException e) { throw new AssertionError(e); }
        });
        worker.start();
        assertTrue(ready.await(2, TimeUnit.SECONDS));
        transport.receive(initial(channel, CANCEL, new byte[0], 0), now);
        recorder.reports.clear();
        released.countDown();
        worker.join(2000);
        assertFalse(worker.isAlive());
        assertFalse(accepted.get());
        assertTrue(recorder.reports.isEmpty());
    }

    @Test public void changingChannelsClearsRetainedAssertionsButNextAssertionOnSameChannelDoesNot()
            throws IOException {
        long other = allocate();
        recorder.clear();
        deliver(channel, CBOR, new byte[]{2});
        transport.complete(request(), new byte[]{0}, now);
        int resets = recorder.resets;
        deliver(channel, CBOR, new byte[]{8});
        assertEquals(resets, recorder.resets);
        transport.complete(recorder.requests.get(1), new byte[]{0}, now);
        deliver(other, CBOR, new byte[]{8});
        assertEquals(resets + 1, recorder.resets);
    }

    @Test public void incompleteAssemblyTimesOutAndReleasesDeviceForOtherChannels() throws IOException {
        long other = allocate();
        recorder.clear();
        transport.receive(frames(channel, CBOR, patterned(100)).get(0), now);
        transport.tick(FRAGMENT_TIMEOUT_MS - 1);
        assertTrue(recorder.reports.isEmpty());
        now = FRAGMENT_TIMEOUT_MS;
        transport.tick(now);
        assertError(channel, ERR_MSG_TIMEOUT);
        recorder.reports.clear();
        deliver(other, PING, new byte[]{9});
        assertArrayEquals(new byte[]{9}, decode(other, PING, recorder.reports));
    }

    @Test public void validFragmentsRefreshAssemblyTimeoutWithoutCompletingPartialCommand() throws IOException {
        List<byte[]> pending = frames(channel, CBOR, patterned(180));
        transport.receive(pending.get(0), 0);
        transport.receive(pending.get(1), 2000);
        transport.tick(FRAGMENT_TIMEOUT_MS);
        assertTrue(recorder.reports.isEmpty());
        transport.tick(2000 + FRAGMENT_TIMEOUT_MS);
        assertError(channel, ERR_MSG_TIMEOUT);
        assertTrue(recorder.requests.isEmpty());
    }

    @Test public void keepalivesReportPresenceAndProcessingAtHundredMillisecondIntervals() throws IOException {
        deliver(channel, CBOR, new byte[]{1});
        assertKeepalive(STATUS_PROCESSING);
        recorder.reports.clear();
        assertTrue(transport.keepAlive(request(), STATUS_UPNEEDED, 10));
        assertKeepalive(STATUS_UPNEEDED);
        recorder.reports.clear();
        transport.tick(109);
        assertTrue(recorder.reports.isEmpty());
        transport.tick(110);
        assertKeepalive(STATUS_UPNEEDED);
        recorder.reports.clear();
        assertTrue(transport.keepAlive(request(), STATUS_PROCESSING, 111));
        assertKeepalive(STATUS_PROCESSING);
    }

    @Test public void keepaliveDoesNotExtendAbsoluteRequestDeadline() throws IOException {
        deliver(channel, CBOR, new byte[]{1});
        Transaction pending = request();
        recorder.reports.clear();
        transport.tick(REQUEST_TIMEOUT_MS - 1);
        assertKeepalive(STATUS_PROCESSING);
        recorder.reports.clear();
        transport.tick(REQUEST_TIMEOUT_MS);
        assertError(channel, ERR_MSG_TIMEOUT);
        assertEquals(Arrays.asList(pending), recorder.cancelled);
        assertFalse(transport.complete(pending, new byte[]{0}, REQUEST_TIMEOUT_MS));
        assertArrayEquals(new byte[1], recorder.borrowedCommands.get(0));
    }

    @Test public void approvalTokenCheckExpiresStalledRequestWithoutATimerThread() throws IOException {
        deliver(channel, CBOR, new byte[]{1});
        Transaction pending = request();
        recorder.reports.clear();
        assertFalse(transport.isActive(pending, REQUEST_TIMEOUT_MS));
        assertError(channel, ERR_MSG_TIMEOUT);
        assertEquals(Arrays.asList(pending), recorder.cancelled);
    }

    @Test public void slightlyOlderCrossThreadTimestampCannotReviveAnExpiredRequest() throws IOException {
        deliver(channel, CBOR, new byte[]{1});
        Transaction pending = request();
        transport.tick(REQUEST_TIMEOUT_MS);
        recorder.reports.clear();
        assertFalse(transport.complete(pending, new byte[]{0}, REQUEST_TIMEOUT_MS - 1));
        assertTrue(recorder.reports.isEmpty());
    }

    @Test public void synchronousCompletionFromRequestCallbackIsSupported() throws IOException {
        recorder.onRequest = (pending, bytes) -> {
            try { assertTrue(transport.complete(pending, new byte[]{0, 42}, now)); }
            catch (IOException e) { throw new AssertionError(e); }
        };
        deliver(channel, CBOR, new byte[]{4});
        assertEquals(2, recorder.reports.size());
        assertArrayEquals(new byte[]{0, 42}, decode(channel, CBOR,
                recorder.reports.subList(1, recorder.reports.size())));
        assertFalse(transport.isActive(request(), now));
        recorder.reports.clear();
        transport.tick(1000);
        assertTrue(recorder.reports.isEmpty());
    }

    @Test public void invalidBackendResponseAbortsAndClearsApproval() throws IOException {
        for (int length : new int[]{0, MAX_RESPONSE_SIZE + 1}) {
            recorder.clear();
            deliver(channel, CBOR, new byte[]{4});
            Transaction pending = request();
            recorder.reports.clear();
            assertTrue(transport.complete(pending, new byte[length], now));
            assertError(channel, ERR_INVALID_LEN);
            assertFalse(transport.isActive(pending, now));
            assertEquals(Arrays.asList(pending), recorder.cancelled);
        }
    }

    @Test public void listenerFailureDoesNotLeaveAnActiveRequestOrRetainedCommand() throws IOException {
        recorder.onRequest = (pending, bytes) -> { throw new IllegalStateException("worker rejected"); };
        deliver(channel, CBOR, new byte[]{4});
        assertEquals(2, recorder.reports.size());
        assertArrayEquals(new byte[]{(byte) ERR_OTHER}, decode(channel, ERROR,
                recorder.reports.subList(1, recorder.reports.size())));
        assertFalse(transport.isActive(request(), now));
        assertArrayEquals(new byte[1], recorder.borrowedCommands.get(0));
    }

    @Test public void reportIoFailureClosesTransportAndInvalidatesPendingWork() throws IOException {
        deliver(channel, CBOR, new byte[]{1});
        Transaction pending = request();
        recorder.failReports = true;
        try {
            transport.keepAlive(pending, STATUS_UPNEEDED, now);
            fail("An I/O failure must reach the gadget controller.");
        } catch (IOException expected) { }
        assertEquals(Arrays.asList(pending), recorder.cancelled);
        assertArrayEquals(new byte[1], recorder.borrowedCommands.get(0));
        assertFalse(transport.isActive(pending));
        assertFalse(transport.complete(pending, new byte[]{0}, now));
    }

    @Test public void closeErasesRequestIsIdempotentAndIgnoresAllFurtherInput() throws IOException {
        deliver(channel, CBOR, patterned(100));
        Transaction pending = request();
        transport.close();
        int resets = recorder.resets;
        transport.close();
        assertEquals(resets, recorder.resets);
        assertEquals(Arrays.asList(pending), recorder.cancelled);
        assertArrayEquals(new byte[100], recorder.borrowedCommands.get(0));
        recorder.reports.clear();
        deliver(channel, PING, new byte[]{1});
        transport.tick(REQUEST_TIMEOUT_MS);
        assertTrue(recorder.reports.isEmpty());
        assertFalse(transport.complete(pending, new byte[]{0}, now));
    }

    @Test public void rejectsPartialReportsAndReportIdPrefixesAtApiBoundary() throws IOException {
        for (int size : new int[]{0, 63, 65}) {
            try { transport.receive(new byte[size], now); fail("Invalid HID report size."); }
            catch (IllegalArgumentException expected) { }
        }
        assertTrue(recorder.reports.isEmpty());
    }

    private Transaction request() { return recorder.requests.get(0); }

    private long allocate() throws IOException {
        int before = recorder.reports.size();
        transport.receive(initial(BROADCAST_CHANNEL, INIT, new byte[8], 8), now);
        byte[] response = decode(BROADCAST_CHANNEL, INIT,
                recorder.reports.subList(before, recorder.reports.size()));
        return cid(response, 8);
    }

    private void deliver(long target, int command, byte[] data) throws IOException {
        for (byte[] report : frames(target, command, data)) transport.receive(report, now);
    }

    private void assertError(long target, int error) {
        assertArrayEquals(new byte[]{(byte) error}, decode(target, ERROR, recorder.reports));
    }

    private void assertKeepalive(int status) {
        assertArrayEquals(new byte[]{(byte) status}, decode(channel, KEEPALIVE, recorder.reports));
    }

    /** Host-side framing built separately from the device implementation, with nonzero padding. */
    private static List<byte[]> frames(long channel, int command, byte[] data) {
        List<byte[]> reports = new ArrayList<>();
        reports.add(initial(channel, command, data, data.length));
        int position = Math.min(57, data.length);
        int sequence = 0;
        while (position < data.length) {
            int amount = Math.min(59, data.length - position);
            reports.add(continuation(channel, sequence++, Arrays.copyOfRange(data, position, position + amount)));
            position += amount;
        }
        return reports;
    }

    private static byte[] initial(long channel, int command, byte[] data, int declaredLength) {
        byte[] report = new byte[64];
        Arrays.fill(report, (byte) 0x5a);
        putCid(report, channel);
        report[4] = (byte) (0x80 | command);
        report[5] = (byte) (declaredLength >>> 8);
        report[6] = (byte) declaredLength;
        System.arraycopy(data, 0, report, 7, Math.min(57, data.length));
        return report;
    }

    private static byte[] continuation(long channel, int sequence, byte[] data) {
        byte[] report = new byte[64];
        Arrays.fill(report, (byte) 0x5a);
        putCid(report, channel);
        report[4] = (byte) sequence;
        System.arraycopy(data, 0, report, 5, Math.min(59, data.length));
        return report;
    }

    /** Host-side decoder verifies command/CID, sequence, full report sizes and every padding byte. */
    private static byte[] decode(long channel, int command, List<byte[]> reports) {
        assertFalse("Expected a response", reports.isEmpty());
        byte[] first = reports.get(0);
        assertEquals(64, first.length);
        assertEquals(channel, cid(first, 0));
        assertEquals(0x80 | command, first[4] & 0xff);
        int length = ((first[5] & 0xff) << 8) | (first[6] & 0xff);
        ByteArrayOutputStream payload = new ByteArrayOutputStream();
        int firstAmount = Math.min(57, length);
        payload.write(first, 7, firstAmount);
        for (int i = 7 + firstAmount; i < 64; i++) assertEquals(0, first[i]);
        for (int index = 1; index < reports.size(); index++) {
            byte[] continuation = reports.get(index);
            assertEquals(64, continuation.length);
            assertEquals(channel, cid(continuation, 0));
            assertEquals(index - 1, continuation[4] & 0xff);
            int amount = Math.min(59, length - payload.size());
            assertTrue("Unexpected extra response report", amount > 0);
            payload.write(continuation, 5, amount);
            for (int i = 5 + amount; i < 64; i++) assertEquals(0, continuation[i]);
        }
        assertEquals(length, payload.size());
        return payload.toByteArray();
    }

    private static byte[] patterned(int length) {
        byte[] bytes = new byte[length];
        for (int i = 0; i < length; i++) bytes[i] = (byte) (i * 31 + 9);
        return bytes;
    }

    private static long cid(byte[] bytes, int offset) {
        long result = 0;
        for (int i = offset; i < offset + 4; i++) result = (result << 8) | (bytes[i] & 0xffL);
        return result;
    }

    private static void putCid(byte[] report, long channel) {
        for (int i = 3; i >= 0; i--) { report[i] = (byte) channel; channel >>>= 8; }
    }

    private interface RequestCallback { void accept(Transaction pending, byte[] bytes); }

    private static class Recorder implements CtapHidTransport.Listener {
        final List<byte[]> reports = new ArrayList<>();
        final List<Transaction> requests = new ArrayList<>();
        final List<byte[]> borrowedCommands = new ArrayList<>();
        final List<Transaction> cancelled = new ArrayList<>();
        int resets;
        boolean failReports;
        RequestCallback onRequest;

        @Override public void onReport(byte[] report) throws IOException {
            if (failReports) throw new IOException("Disconnected");
            reports.add(report);
        }

        @Override public void onRequest(Transaction transaction, byte[] command) {
            requests.add(transaction);
            borrowedCommands.add(command);
            if (onRequest != null) onRequest.accept(transaction, command);
        }

        @Override public void onCancelled(Transaction transaction) { cancelled.add(transaction); }
        @Override public void onSessionReset() { resets++; }

        void clear() {
            reports.clear(); requests.clear(); borrowedCommands.clear(); cancelled.clear(); resets = 0;
        }
    }
}
