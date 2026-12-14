package net.pp3345.ykdroid.fido.hybrid;

import net.pp3345.ykdroid.fido.Cbor;

import org.junit.Test;

import java.io.IOException;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import okhttp3.OkHttpClient;
import okhttp3.Response;
import okhttp3.WebSocket;
import okhttp3.WebSocketListener;
import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;
import okhttp3.mockwebserver.RecordedRequest;
import okio.ByteString;

import static net.pp3345.ykdroid.fido.hybrid.HybridFixtures.*;
import static org.junit.Assert.*;

public class HybridSessionTest {
    @Test public void websocketHandshakeAdvertAndEncryptedRequestResponseInteroperate() throws Exception {
        try (Relay relay = new Relay("aabbcc", "fido.cable")) {
            relay.start();
            RecordedRequest request = relay.server.takeRequest(5, TimeUnit.SECONDS);
            assertNotNull(request);
            assertEquals("/cable/new/" + TUNNEL_ID, request.getPath());
            assertEquals("fido.cable", request.getHeader("Sec-WebSocket-Protocol"));
            assertEquals("wss://cable.ua5v.com", request.getHeader("Origin"));
            assertFalse(relay.session.isOpen());
            assertThrows(IOException.class, () -> relay.session.respond(new byte[]{0}));
            assertNull("getInfo must not be sent before authentication", relay.frames.poll(150, TimeUnit.MILLISECONDS));
            TestHybridInitiator browser = relay.authenticate();
            assertTrue(relay.session.isOpen());
            relay.send(browser.encrypt(hex("0104")));
            assertArrayEquals(hex("04"), take(relay.requests));
            relay.session.respond(hex("00"));
            assertArrayEquals(hex("0100"), browser.decrypt(take(relay.frames)));
            assertThrows(IOException.class, () -> relay.session.respond(hex("00")));
            relay.send(browser.encrypt(hex("0106a10102")));
            assertArrayEquals(hex("06a10102"), take(relay.requests));
            relay.session.respond(hex("00a10102"));
            assertArrayEquals(hex("0100a10102"), browser.decrypt(take(relay.frames)));
            relay.session.close();
            assertFalse(relay.session.isOpen());
            assertThrows(IllegalStateException.class, relay.payload::getSecret);
        }
    }

    @Test public void rejectsConcurrentRequestsWithoutExposingTheSecondCommand() throws Exception {
        try (Relay relay = new Relay("aabbcc", "fido.cable")) {
            relay.start();
            TestHybridInitiator browser = relay.authenticate();
            relay.send(browser.encrypt(hex("0104")));
            assertArrayEquals(hex("04"), take(relay.requests));
            relay.send(browser.encrypt(hex("0104")));
            assertNotNull(take(relay.closed));
            assertNull(relay.requests.poll());
            assertFalse(relay.session.isOpen());
            assertThrows(IOException.class, () -> relay.session.respond(new byte[]{0}));
        }
    }

    @Test public void rejectsInvalidRoutingAndWrongOrMissingSubprotocolBeforeAdvertising() throws Exception {
        for (String route : new String[]{null, "", "aabbc", "aabbcc00", "ggbbcc"}) {
            try (Relay relay = new Relay(route, "fido.cable")) {
                relay.start();
                assertNotNull(take(relay.closed));
                assertNull(relay.adverts.poll());
                assertNull(relay.frames.poll());
                assertThrows(IllegalStateException.class, relay.payload::getSecret);
            }
        }
        for (String protocol : new String[]{null, "other"}) {
            try (Relay relay = new Relay("aabbcc", protocol)) {
                relay.start();
                assertNotNull(take(relay.closed));
                assertNull(relay.adverts.poll());
                assertNull(relay.frames.poll());
            }
        }
    }

    @Test public void textFramesInvalidHandshakeAndOversizedFramesCloseWithoutDispatch() throws Exception {
        for (int invalid = 0; invalid < 3; invalid++) {
            try (Relay relay = new Relay("aabbcc", "fido.cable")) {
                relay.start();
                take(relay.adverts);
                WebSocket ws = take(relay.sockets);
                if (invalid == 0) assertTrue(ws.send("not binary"));
                else assertTrue(ws.send(ByteString.of(new byte[invalid == 1 ? 81 : 65537])));
                assertNotNull(take(relay.closed));
                assertNull(relay.requests.poll());
                assertNull(relay.frames.poll());
            }
        }
    }

    @Test public void tamperedReplayAndShutdownFramesCloseSecureConnection() throws Exception {
        for (int invalid = 0; invalid < 3; invalid++) {
            try (Relay relay = new Relay("aabbcc", "fido.cable")) {
                relay.start();
                TestHybridInitiator browser = relay.authenticate();
                if (invalid == 0) {
                    byte[] frame = browser.encrypt(hex("0104"));
                    frame[frame.length - 1] ^= 1;
                    relay.send(frame);
                } else if (invalid == 1) {
                    byte[] frame = browser.encrypt(hex("0104"));
                    relay.send(frame);
                    take(relay.requests);
                    relay.session.respond(new byte[]{0});
                    take(relay.frames);
                    relay.send(frame);
                } else relay.send(browser.encrypt(new byte[]{0}));
                assertNotNull(take(relay.closed));
                assertFalse(relay.session.isOpen());
                assertNull(relay.requests.poll());
            }
        }
    }

    @Test public void routingIdDecodingRejectsWhitespaceAndNonAsciiHex() throws Exception {
        assertArrayEquals(hex("aabbcc"), HybridSession.decodeRoutingId("AaBbCc"));
        for (String value : new String[]{" aabbcc", "aabbcc ", "\uff41abbcc", "aabbcc\n", "aabb-cc"})
            assertThrows(IOException.class, () -> HybridSession.decodeRoutingId(value));
    }

    private static <T> T take(BlockingQueue<T> queue) throws InterruptedException {
        T result = queue.poll(5, TimeUnit.SECONDS);
        assertNotNull("Expected callback/frame did not arrive", result);
        return result;
    }

    private static final class Relay implements AutoCloseable {
        final MockWebServer server = new MockWebServer();
        final BlockingQueue<WebSocket> sockets = new LinkedBlockingQueue<>();
        final BlockingQueue<byte[]> frames = new LinkedBlockingQueue<>();
        final BlockingQueue<byte[]> adverts = new LinkedBlockingQueue<>();
        final BlockingQueue<byte[]> requests = new LinkedBlockingQueue<>();
        final BlockingQueue<String> closed = new LinkedBlockingQueue<>();
        final QRHybridPayload payload;
        final HybridSession session;
        WebSocket peer;

        Relay(String route, String protocol) throws Exception {
            MockResponse response = new MockResponse().withWebSocketUpgrade(new WebSocketListener() {
                @Override public void onOpen(WebSocket socket, Response response) { sockets.add(socket); }
                @Override public void onMessage(WebSocket socket, ByteString bytes) { frames.add(bytes.toByteArray()); }
            });
            if (route != null) response.setHeader("X-caBLE-Routing-ID", route);
            if (protocol != null) response.setHeader("Sec-WebSocket-Protocol", protocol);
            server.enqueue(response);
            server.start();
            payload = QRHybridPayload.parse(QR);
            session = new HybridSession(payload, 0, hex("a10101"), new HybridSession.Listener() {
                @Override public void onStatus(String message) { }
                @Override public void onAdvert(byte[] data) { adverts.add(data.clone()); }
                @Override public void onRequest(byte[] data) { requests.add(data.clone()); }
                @Override public void onClosed(String message) { closed.add(message); }
            }, new OkHttpClient.Builder().readTimeout(0, TimeUnit.SECONDS).build(),
                    server.url("/").toString().replaceAll("/$", ""));
        }

        void start() throws Exception { session.start(); }

        TestHybridInitiator authenticate() throws Exception {
            byte[] advert = take(adverts);
            peer = take(sockets);
            TestHybridInitiator browser = new TestHybridInitiator();
            send(browser.initial(TestHybridInitiator.pskFromAdvert(advert)));
            browser.acceptReply(take(frames));
            Object info = Cbor.decode(browser.decrypt(take(frames)));
            assertTrue(info instanceof Map);
            assertArrayEquals(hex("a10101"), (byte[]) ((Map<?, ?>) info).get(1L));
            assertEquals(1, ((Map<?, ?>) info).size());
            return browser;
        }

        void send(byte[] bytes) { assertTrue(peer.send(ByteString.of(bytes))); }

        @Override public void close() throws Exception {
            session.close();
            server.shutdown();
        }
    }
}
