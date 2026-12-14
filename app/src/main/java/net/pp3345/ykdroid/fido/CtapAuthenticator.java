package net.pp3345.ykdroid.fido;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * CTAP2 ES256 core, with none attestation and no PIN or extension claims.
 * https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-20210615.html
 * Approval is an in-process trust boundary: only trusted UI code may issue it after fresh system authentication.
 */
public final class CtapAuthenticator {
    public static final int MAX_MESSAGE_SIZE = 4096;
    private static final int INVALID_COMMAND = 0x01;
    private static final int INVALID_CBOR = 0x12;
    private static final int MISSING_PARAMETER = 0x14;
    private static final int LIMIT_EXCEEDED = 0x15;
    private static final int UNSUPPORTED_EXTENSION = 0x16;
    private static final int CREDENTIAL_EXCLUDED = 0x19;
    private static final int UNSUPPORTED_ALGORITHM = 0x26;
    private static final int OPERATION_DENIED = 0x27;
    private static final int UNSUPPORTED_OPTION = 0x2b;
    private static final int INVALID_OPTION = 0x2c;
    private static final int NO_CREDENTIALS = 0x2e;
    private static final int NOT_ALLOWED = 0x30;
    private static final int OTHER = 0x7f;
    private final PasskeyVault vault;
    private final HardwareCredentialProvider hardware;
    private final List<String> transports;
    private final boolean deviceBound;
    private List<PasskeyCredential> pending = Collections.emptyList();
    private Request pendingRequest;
    private long pendingDeadline;

    public CtapAuthenticator(PasskeyVault vault) { this(vault, null, null, false); }

    public CtapAuthenticator(PasskeyVault vault, HardwareCredentialProvider hardware) {
        this(vault, hardware, null, false);
    }

    public CtapAuthenticator(PasskeyVault vault, HardwareCredentialProvider hardware, List<String> transports) {
        this(vault, hardware, transports, false);
    }

    public CtapAuthenticator(PasskeyVault vault, HardwareCredentialProvider hardware,
                             List<String> transports, boolean deviceBound) {
        if (vault == null) throw new IllegalArgumentException("Missing authenticator storage.");
        this.vault = vault;
        this.hardware = hardware;
        this.transports = transports == null || transports.isEmpty()
                ? null : Collections.unmodifiableList(new ArrayList<>(transports));
        this.deviceBound = deviceBound;
    }

    /** CBOR only, for the hybrid post-handshake getInfo field and CTAP2 authenticatorGetInfo. */
    public byte[] getInfo() throws IOException {
        Map<Object, Object> options = map("rk", true, "up", true, "uv", true, "plat", false);
        Map<Object, Object> info = map(1L, Collections.singletonList("FIDO_2_0"), 3L, new byte[16],
                4L, options, 5L, (long) MAX_MESSAGE_SIZE, 7L, 32L, 8L, 128L,
                10L, Collections.singletonList(map("type", "public-key", "alg", -7L)));
        if (transports != null) info.put(9L, transports);
        return Cbor.encode(info, MAX_MESSAGE_SIZE);
    }

    /** Validates a command before displaying any remote text in a consent screen. */
    public synchronized RequestInfo inspect(byte[] command) throws IOException {
        Request request = null;
        try {
            request = parse(command);
            String name = request.userName;
            if (request.code == 2 && request.userPresence && vault.isUnlocked()) {
                List<PasskeyCredential> matches = vault.find(request.rpId, request.allowedIds);
                if (matches.size() == 1) name = matches.get(0).getUserName();
            }
            return new RequestInfo(request.code, request.rpId, name, request.userPresence);
        } catch (CtapError e) { throw new IOException("Unsupported or invalid authenticator request (" + e.status + ")."); }
        finally { if (request != null) request.destroy(); }
    }

    /** Complete request and response, including the CTAP command/status byte. */
    public synchronized byte[] handle(byte[] command, Approval approval) {
        byte[] snapshot = command == null ? null : command.clone();
        Request request = null;
        try {
            request = parse(snapshot);
            if (request.code == 8) return nextAssertion();
            cancel();
            if (request.code == 4) return success(getInfo());
            boolean preflight = request.code == 2 && !request.userPresence;
            if (!vault.isUnlocked() || (!preflight && (approval == null || !approval.consume(snapshot))))
                throw new CtapError(OPERATION_DENIED);
            if (Thread.currentThread().isInterrupted()) throw new CtapError(OPERATION_DENIED);
            return request.code == 1 ? makeCredential(request) : preflight ? preflight(request) : getAssertion(request);
        } catch (CtapError e) { cancel(); return new byte[]{(byte) e.status}; }
        catch (IOException | GeneralSecurityException | RuntimeException e) { cancel(); return new byte[]{(byte) OTHER}; }
        finally {
            if (snapshot != null) Arrays.fill(snapshot, (byte) 0);
            if (request != null && request != pendingRequest) request.destroy();
        }
    }

    public synchronized void cancel() {
        if (pendingRequest != null) pendingRequest.destroy();
        pending = Collections.emptyList(); pendingRequest = null; pendingDeadline = 0;
    }

    private byte[] makeCredential(Request request) throws IOException, GeneralSecurityException, CtapError {
        if (!request.excludedIds.isEmpty() && !vault.find(request.rpId, request.excludedIds).isEmpty()) {
            throw new CtapError(CREDENTIAL_EXCLUDED);
        }
        List<PasskeyCredential> existing = vault.listCredentials();
        boolean replaces = false;
        if (request.resident) for (PasskeyCredential credential : existing) {
            if (credential.isResident() && credential.getRpId().equals(request.rpId) &&
                    MessageDigest.isEqual(credential.getUserId(), request.userId)) replaces = true;
        }
        if (existing.size() >= PasskeyVault.MAX_CREDENTIALS && !replaces) throw new CtapError(0x28);
        PasskeyCredential credential = (deviceBound && hardware != null)
                ? PasskeyCredential.createDeviceBound(request.rpId, request.userName,
                        request.displayName, request.userId, request.resident, hardware)
                : PasskeyCredential.create(request.rpId, request.userName,
                        request.displayName, request.userId, request.resident);
        boolean committed = false;
        try {
            byte[] authData = authenticatorData(request.rpId, credential, true);
            byte[] encoded = Cbor.encode(map(1L, "none", 2L, authData, 3L, Collections.emptyMap()), MAX_MESSAGE_SIZE);
            if (Thread.currentThread().isInterrupted()) throw new CtapError(OPERATION_DENIED);
            vault.add(credential); committed = true;
            return success(encoded);
        } finally {
            if (!committed) {
                if (credential.isDeviceBound() && hardware != null) {
                    try { hardware.delete(credential.getHardwareAlias()); }
                    catch (IOException | GeneralSecurityException ignored) { }
                }
                credential.destroy();
            }
        }
    }

    private byte[] getAssertion(Request request) throws IOException, GeneralSecurityException, CtapError {
        List<PasskeyCredential> matches = vault.find(request.rpId, request.allowedIds);
        if (matches.isEmpty()) throw new CtapError(NO_CREDENTIALS);
        byte[] response = assertion(request, matches.get(0), matches.size());
        if (matches.size() > 1) {
            pending = new ArrayList<>(matches.subList(1, matches.size()));
            pendingRequest = request;
            pendingDeadline = System.nanoTime() + 30_000_000_000L;
        }
        return response;
    }

    /**
     * CTAP pre-flight only proves that an allow-list credential ID is present. It deliberately
     * does not invoke the private key, update Last used, expose account data, or claim UP/UV.
     * The fixed DER signature is syntactically valid but cannot authenticate an RP assertion;
     * Windows follows with a normal up=true request, which still requires fresh system approval.
     */
    private byte[] preflight(Request request) throws IOException, GeneralSecurityException, CtapError {
        if (request.allowedIds == null || request.allowedIds.isEmpty()) throw new CtapError(NO_CREDENTIALS);
        List<PasskeyCredential> matches = vault.find(request.rpId, request.allowedIds);
        if (matches.isEmpty()) throw new CtapError(NO_CREDENTIALS);
        PasskeyCredential credential = matches.get(0);
        ByteArrayOutputStream authData = new ByteArrayOutputStream();
        authData.write(MessageDigest.getInstance("SHA-256").digest(request.rpId.getBytes(StandardCharsets.UTF_8)));
        authData.write(0); // Silent lookup: neither user presence nor user verification was performed.
        authData.write(new byte[4]);
        byte[] response = Cbor.encode(map(1L, map("type", "public-key", "id", credential.getCredentialId()),
                2L, authData.toByteArray(), 3L, new byte[]{0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01}),
                MAX_MESSAGE_SIZE);
        return success(response);
    }

    private byte[] nextAssertion() throws IOException, GeneralSecurityException, CtapError {
        if (!vault.isUnlocked() || pending.isEmpty() || pendingRequest == null || System.nanoTime() > pendingDeadline) {
            throw new CtapError(NOT_ALLOWED);
        }
        PasskeyCredential credential = pending.get(0);
        pending = new ArrayList<>(pending.subList(1, pending.size()));
        byte[] response = assertion(pendingRequest, credential, 0);
        if (pending.isEmpty()) cancel();
        return response;
    }

    private byte[] assertion(Request request, PasskeyCredential credential, int count) throws IOException, GeneralSecurityException {
        byte[] authData = authenticatorData(request.rpId, credential, false);
        byte[] signed = Arrays.copyOf(authData, authData.length + request.clientDataHash.length);
        System.arraycopy(request.clientDataHash, 0, signed, authData.length, request.clientDataHash.length);
        byte[] signature = credential.sign(signed, hardware);
        Map<Object, Object> response = map(1L, map("type", "public-key", "id", credential.getCredentialId()),
                2L, authData, 3L, signature);
        if (credential.isResident()) {
            response.put(4L, map("id", credential.getUserId(), "name", credential.getUserName(),
                    "displayName", credential.getDisplayName()));
        }
        if (count > 1) response.put(5L, (long) count);
        byte[] encoded = success(Cbor.encode(response, MAX_MESSAGE_SIZE));
        vault.recordUse(credential);
        return encoded;
    }

    private static byte[] authenticatorData(String rpId, PasskeyCredential credential, boolean attested) throws IOException, GeneralSecurityException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        bytes.write(MessageDigest.getInstance("SHA-256").digest(rpId.getBytes(StandardCharsets.UTF_8)));
        // UP+UV after bound system-auth approval; BE is immutable for each credential.
        bytes.write(0x01 | 0x04 | (credential.isBackupEligible() ? 0x08 : 0) |
                (credential.isBackedUp() ? 0x10 : 0) | (attested ? 0x40 : 0));
        bytes.write(new byte[4]); // Counter intentionally unsupported (0) for portable credentials.
        if (attested) {
            bytes.write(new byte[16]);
            byte[] id = credential.getCredentialId();
            bytes.write((id.length >>> 8) & 0xff); bytes.write(id.length & 0xff); bytes.write(id);
            bytes.write(Cbor.encode(credential.cosePublicKey(), MAX_MESSAGE_SIZE));
        }
        return bytes.toByteArray();
    }

    private static Request parse(byte[] command) throws CtapError {
        if (command == null || command.length == 0) throw new CtapError(INVALID_COMMAND);
        if (command.length > MAX_MESSAGE_SIZE) throw new CtapError(0x39);
        int code = command[0] & 0xff;
        if (code == 4 || code == 8) {
            if (command.length != 1) throw new CtapError(INVALID_CBOR);
            return new Request(code);
        }
        if (code != 1 && code != 2) throw new CtapError(INVALID_COMMAND);
        Map<?, ?> parameters;
        try {
            Object decoded = Cbor.decodeLenient(Arrays.copyOfRange(command, 1, command.length), MAX_MESSAGE_SIZE, 8, 1024);
            if (!(decoded instanceof Map)) throw new CtapError(0x11);
            parameters = (Map<?, ?>) decoded;
        } catch (IOException e) { throw new CtapError(INVALID_CBOR); }
        for (Object key : parameters.keySet()) {
            if (!(key instanceof Long) || ((Long) key) < 1) {
                throw new CtapError(INVALID_CBOR);
            }
        }
        Request request = new Request(code);
        if (code == 1) {
            request.clientDataHash = bytes(required(parameters, 1), 32, 32);
            Map<?, ?> rp = objectMap(required(parameters, 2));
            request.rpId = text(required(rp, "id"), 253, false);
            if (rp.containsKey("name")) text(rp.get("name"), 128, true);
            Map<?, ?> user = objectMap(required(parameters, 3));
            request.userId = bytes(required(user, "id"), 1, 64);
            request.userName = user.containsKey("name") ? text(user.get("name"), 128, true) : "";
            request.displayName = user.containsKey("displayName") ? text(user.get("displayName"), 128, true) : request.userName;
            Object params = required(parameters, 4);
            if (!(params instanceof List) || ((List<?>) params).isEmpty() || ((List<?>) params).size() > 64) throw new CtapError(0x11);
            boolean supported = false;
            for (Object candidate : (List<?>) params) {
                Map<?, ?> algorithm = objectMap(candidate);
                String type = text(required(algorithm, "type"), 32, false);
                Object alg = required(algorithm, "alg");
                if (!(alg instanceof Long)) throw new CtapError(0x11);
                if ("public-key".equals(type) && ((Long) alg) == -7) supported = true;
            }
            if (!supported) throw new CtapError(UNSUPPORTED_ALGORITHM);
            if (parameters.containsKey(5L)) request.excludedIds = descriptors(parameters.get(5L), true);
            if (parameters.containsKey(6L)) extensions(parameters.get(6L));
            if (parameters.containsKey(7L)) options(parameters.get(7L), request);
        } else {
            request.rpId = text(required(parameters, 1), 253, false);
            request.clientDataHash = bytes(required(parameters, 2), 32, 32);
            request.allowedIds = parameters.containsKey(3L) ? descriptors(parameters.get(3L), true) : null;
            if (parameters.containsKey(4L)) extensions(parameters.get(4L));
            if (parameters.containsKey(5L)) options(parameters.get(5L), request);
        }
        try { PasskeyCredential.validateRpId(request.rpId); }
        catch (IOException e) { throw new CtapError(0x02); }
        return request;
    }

    private static void options(Object object, Request request) throws CtapError {
        Map<?, ?> options = objectMap(object);
        for (Map.Entry<?, ?> entry : options.entrySet()) {
            if (!(entry.getValue() instanceof Boolean)) throw new CtapError(0x11);
            if ("rk".equals(entry.getKey()) && request.code == 1) request.resident = (Boolean) entry.getValue();
            else if ("uv".equals(entry.getKey())) { /* Fresh system UV is always required by this authenticator. */ }
            else if ("up".equals(entry.getKey())) {
                if (request.code == 1 && !((Boolean) entry.getValue())) throw new CtapError(INVALID_OPTION);
                request.userPresence = (Boolean) entry.getValue();
            } else throw new CtapError(UNSUPPORTED_OPTION);
        }
    }

    private static void extensions(Object extensions) throws CtapError {
        // Per CTAP2 §9, extensions are optional and authenticators MUST ignore unrecognized extensions.
        objectMap(extensions);
    }

    private static List<byte[]> descriptors(Object object, boolean allowList) throws CtapError {
        if (object == null && !allowList) return Collections.emptyList();
        if (!(object instanceof List)) throw new CtapError(0x11);
        List<?> descriptors = (List<?>) object;
        if (descriptors.size() > 64) throw new CtapError(LIMIT_EXCEEDED);
        List<byte[]> ids = new ArrayList<>();
        for (Object descriptor : descriptors) {
            Map<?, ?> entry = objectMap(descriptor);
            String type = text(required(entry, "type"), 32, false);
            byte[] id = bytes(required(entry, "id"), 1, 1024);
            if (entry.containsKey("transports")) {
                Object transports = entry.get("transports");
                if (!(transports instanceof List) || ((List<?>) transports).size() > 8) throw new CtapError(0x11);
                for (Object transport : (List<?>) transports) text(transport, 32, false);
            }
            if ("public-key".equals(type)) ids.add(id);
        }
        return ids;
    }

    private static Object required(Map<?, ?> map, Object key) throws CtapError {
        Object normalized = key instanceof Integer ? ((Integer) key).longValue() : key;
        if (!map.containsKey(normalized)) throw new CtapError(MISSING_PARAMETER);
        return map.get(normalized);
    }
    private static Map<?, ?> objectMap(Object value) throws CtapError { if (!(value instanceof Map)) throw new CtapError(0x11); return (Map<?, ?>) value; }
    private static byte[] bytes(Object value, int min, int max) throws CtapError {
        if (!(value instanceof byte[]) || ((byte[]) value).length < min || ((byte[]) value).length > max) throw new CtapError(0x11);
        return (byte[]) value;
    }
    private static String text(Object value, int max, boolean empty) throws CtapError {
        if (!(value instanceof String)) throw new CtapError(0x11);
        try { PasskeyCredential.validateText((String) value, max, empty); }
        catch (IOException e) { throw new CtapError(0x02); }
        return (String) value;
    }
    private static byte[] success(byte[] data) { byte[] response = new byte[data.length + 1]; System.arraycopy(data, 0, response, 1, data.length); return response; }
    private static Map<Object, Object> map(Object... fields) {
        Map<Object, Object> result = new LinkedHashMap<>();
        for (int i = 0; i < fields.length; i += 2) result.put(fields[i], fields[i + 1]);
        return result;
    }

    private static final class Request {
        final int code;
        String rpId = "";
        String userName = "";
        String displayName = "";
        byte[] userId;
        byte[] clientDataHash;
        List<byte[]> excludedIds = Collections.emptyList();
        List<byte[]> allowedIds;
        boolean resident;
        boolean userPresence = true;
        Request(int code) { this.code = code; }
        void destroy() {
            if (clientDataHash != null) Arrays.fill(clientDataHash, (byte) 0);
            if (userId != null) Arrays.fill(userId, (byte) 0);
            for (byte[] id : excludedIds) Arrays.fill(id, (byte) 0);
            if (allowedIds != null) for (byte[] id : allowedIds) Arrays.fill(id, (byte) 0);
        }
    }
    private static final class CtapError extends Exception { final int status; CtapError(int status) { this.status = status; } }

    public static final class RequestInfo {
        private final int code;
        private final String rpId;
        private final String userName;
        private final boolean userPresence;
        RequestInfo(int code, String rpId, String userName, boolean userPresence) {
            this.code = code; this.rpId = rpId; this.userName = userName; this.userPresence = userPresence;
        }
        public int getCommandCode() { return code; }
        public String getOperation() { return code == 1 ? "Create passkey" : code == 2 ? "Sign in" : code == 4 ? "Authenticator information" : "Next account"; }
        public String getRpId() { return rpId; }
        public String getUserName() { return userName; }
        public boolean requiresUserPresence() { return userPresence; }
    }

    public static final class Approval {
        private final byte[] requestHash;
        private final long deadline;
        private boolean consumed;
        private Approval(byte[] command) {
            requestHash = digest(command);
            deadline = System.nanoTime() + 30_000_000_000L;
        }
        /** Call ONLY after a fresh successful system credential/biometric result and explicit consent. */
        public static Approval afterSystemDeviceAuthentication(byte[] command) {
            if (command == null || command.length == 0 || command.length > MAX_MESSAGE_SIZE) throw new IllegalArgumentException("Invalid approved request.");
            return new Approval(command.clone());
        }
        private synchronized boolean consume(byte[] command) {
            if (consumed || System.nanoTime() > deadline || !MessageDigest.isEqual(requestHash, digest(command))) return false;
            consumed = true; Arrays.fill(requestHash, (byte) 0); return true;
        }
        private static byte[] digest(byte[] command) {
            try { return MessageDigest.getInstance("SHA-256").digest(command); }
            catch (GeneralSecurityException e) { throw new IllegalStateException("SHA-256 unavailable."); }
        }
    }
}
