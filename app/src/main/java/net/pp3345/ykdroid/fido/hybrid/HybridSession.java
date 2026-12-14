package net.pp3345.ykdroid.fido.hybrid;

import java.io.IOException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import net.pp3345.ykdroid.fido.Cbor;

import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import okhttp3.WebSocket;
import okhttp3.WebSocketListener;
import okio.ByteString;

/** One QR-initiated connection. No credentials or decrypted requests reach the relay. */
public final class HybridSession implements AutoCloseable {
    public interface Listener {
        void onStatus(String message);
        void onAdvert(byte[] serviceData);
        void onRequest(byte[] command);
        void onClosed(String message);
    }

    private final QRHybridPayload payload;
    private final int relayId;
    private final byte[] getInfo;
    private final Listener listener;
    private final OkHttpClient client;
    private final String testRelayBaseUrl;
    private WebSocket socket;
    private NoiseSession noise;
    private boolean handshake;
    private boolean pending;
    private boolean closed;

    public HybridSession(QRHybridPayload payload, int relayId, byte[] getInfo, Listener listener) {
        this(payload, relayId, getInfo, listener, new OkHttpClient.Builder().connectTimeout(20, TimeUnit.SECONDS)
                .readTimeout(0, TimeUnit.SECONDS).pingInterval(20, TimeUnit.SECONDS)
                .followRedirects(false).followSslRedirects(false).build(), null);
    }

    /** Local protocol tests only. Production always uses the validated FIDO domain mapping. */
    HybridSession(QRHybridPayload payload, int relayId, byte[] getInfo, Listener listener,
                  OkHttpClient client, String testRelayBaseUrl) {
        this.payload = payload;
        this.relayId = relayId;
        this.getInfo = getInfo.clone();
        this.listener = listener;
        this.client = client;
        this.testRelayBaseUrl = testRelayBaseUrl;
    }

    public synchronized void start() throws Exception {
        if (socket != null || closed) throw new IOException("Connection already used");
        if (relayId < 0 || relayId > 65535) throw new IOException("Invalid relay ID");
        if (relayId < 256 && relayId >= payload.getKnownTunnelServerCount())
            throw new IOException("This browser does not recognize the selected relay");
        String domain = HybridCrypto.decodeTunnelServerDomain(relayId);
        byte[] secret = payload.getSecret();
        byte[] tunnelId = null;
        try {
            tunnelId = HybridCrypto.tunnelId(secret);
            String baseUrl = testRelayBaseUrl == null ? "wss://" + domain : testRelayBaseUrl;
            Request request = new Request.Builder().url(baseUrl + "/cable/new/" + hex(tunnelId))
                    .header("Sec-WebSocket-Protocol", "fido.cable").header("Origin", "wss://" + domain).build();
            listener.onStatus("Connecting to relay…");
            socket = client.newWebSocket(request, new WebSocketListener() {
                @Override public void onOpen(WebSocket ws, Response response) { opened(ws, response); }
                @Override public void onMessage(WebSocket ws, ByteString bytes) { received(bytes.toByteArray()); }
                @Override public void onMessage(WebSocket ws, String text) { fail("Relay sent an invalid message"); }
                @Override public void onFailure(WebSocket ws, Throwable error, Response response) { fail("Relay connection failed. Scan a fresh QR code and retry."); }
                @Override public void onClosing(WebSocket ws, int code, String reason) { fail("Connection closed"); }
                @Override public void onClosed(WebSocket ws, int code, String reason) { fail("Connection closed"); }
            });
        } finally {
            Arrays.fill(secret, (byte) 0);
            if (tunnelId != null) Arrays.fill(tunnelId, (byte) 0);
        }
    }

    private synchronized void opened(WebSocket ws, Response response) {
        if (closed) { ws.cancel(); return; }
        byte[] secret = payload.getSecret();
        byte[] advert = null;
        byte[] psk = null;
        try {
            if (!"fido.cable".equals(response.header("Sec-WebSocket-Protocol"))) throw new IOException("Wrong subprotocol");
            byte[] routing = decodeRoutingId(response.header("X-caBLE-Routing-ID"));
            byte[] nonce = new byte[10];
            new SecureRandom().nextBytes(nonce);
            advert = HybridCrypto.createAdvertPlaintext(nonce, routing, relayId);
            psk = HybridCrypto.derivePsk(secret, advert);
            noise = new NoiseSession(payload, psk);
            listener.onAdvert(HybridCrypto.encryptAdvert(secret, advert));
            listener.onStatus("Keep this screen open while the computer connects…");
        } catch (Exception error) { fail("Could not start the secure connection"); }
        finally {
            Arrays.fill(secret, (byte) 0);
            if (advert != null) Arrays.fill(advert, (byte) 0);
            if (psk != null) Arrays.fill(psk, (byte) 0);
        }
    }

    private synchronized void received(byte[] bytes) {
        if (closed) return;
        byte[] message = null;
        try {
            if (bytes.length > 65536 || noise == null) throw new IOException("Unexpected relay frame");
            if (!handshake) {
                sendRaw(noise.respondToHandshake(bytes));
                handshake = true;
                Map<Object, Object> info = new LinkedHashMap<>();
                info.put(1L, getInfo);
                sendRaw(noise.encrypt(Cbor.encode(info)));
                listener.onStatus("Secure connection established");
                return;
            }
            message = noise.decrypt(bytes);
            if (message.length == 0) throw new IOException("Empty message");
            int type = message[0] & 255;
            if (type == 0 && message.length == 1) { fail("Sign-in connection finished"); return; }
            if (type == 2) { Cbor.decode(Arrays.copyOfRange(message, 1, message.length)); return; }
            if (type != 1 || message.length < 2 || pending) throw new IOException("Unsupported or concurrent request");
            pending = true;
            listener.onRequest(Arrays.copyOfRange(message, 1, message.length));
        } catch (Exception error) { fail("Secure connection failed. Scan a fresh QR code."); }
        finally { Arrays.fill(bytes, (byte) 0); if (message != null) Arrays.fill(message, (byte) 0); }
    }

    public synchronized void respond(byte[] response) throws Exception {
        if (closed || !handshake || !pending) throw new IOException("Request expired");
        if (response == null || response.length == 0 || response.length > 60000) throw new IOException("Invalid response");
        byte[] frame = new byte[1 + response.length];
        frame[0] = 1;
        System.arraycopy(response, 0, frame, 1, response.length);
        try { sendRaw(noise.encrypt(frame)); pending = false; }
        catch (Exception error) { fail("Could not send the response"); throw error; }
        finally { Arrays.fill(frame, (byte) 0); }
    }

    private void sendRaw(byte[] data) throws IOException {
        try { if (socket == null || !socket.send(ByteString.of(data))) throw new IOException("Connection closed"); }
        finally { Arrays.fill(data, (byte) 0); }
    }

    public synchronized boolean isOpen() { return !closed && handshake; }

    private synchronized void fail(String message) {
        if (closed) return;
        close();
        listener.onClosed(message);
    }

    @Override public synchronized void close() {
        if (closed) return;
        closed = true;
        if (socket != null) socket.cancel();
        if (noise != null) noise.close();
        payload.close();
        Arrays.fill(getInfo, (byte) 0);
        client.connectionPool().evictAll();
        client.dispatcher().executorService().shutdown();
    }

    static byte[] decodeRoutingId(String value) throws IOException {
        if (value == null || !value.matches("[0-9a-fA-F]{6}")) throw new IOException("Invalid routing ID");
        byte[] bytes = new byte[3];
        for (int i = 0; i < 3; i++) bytes[i] = (byte) Integer.parseInt(value.substring(2*i, 2*i+2), 16);
        return bytes;
    }

    static String hex(byte[] bytes) {
        StringBuilder result = new StringBuilder(bytes.length * 2);
        final char[] digits = "0123456789abcdef".toCharArray();
        for (byte b : bytes) { result.append(digits[(b & 255) >>> 4]); result.append(digits[b & 15]); }
        return result.toString();
    }
}
