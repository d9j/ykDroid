package net.pp3345.ykdroid.fido;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;

/** ES256 credential. Portable secrets are encrypted; device-bound secrets stay in Android Keystore. */
public final class PasskeyCredential {
    private final String rpId;
    private final String userName;
    private final String displayName;
    private final byte[] userId;
    private final byte[] credentialId;
    private final byte[] publicX;
    private final byte[] publicY;
    private final byte[] privateKey;
    private final String hardwareAlias;
    private final boolean resident;
    private final boolean backedUp;
    private volatile long createdAt;
    private volatile long lastUsedAt;
    private boolean destroyed;

    private PasskeyCredential(String rpId, String userName, String displayName, byte[] userId,
            byte[] credentialId, byte[] privateKey, byte[] publicX, byte[] publicY, boolean resident,
            boolean backedUp, long createdAt, long lastUsedAt, String hardwareAlias) throws IOException {
        validateRpId(rpId);
        validateText(userName, 128, true);
        validateText(displayName, 128, true);
        boolean deviceBound = hardwareAlias != null;
        if (deviceBound) AndroidHardwareCredentialProvider.validateAlias(hardwareAlias);
        if (userId == null || userId.length < 1 || userId.length > 64 || credentialId == null ||
                credentialId.length != 32 || privateKey == null ||
                (deviceBound ? privateKey.length != 0 : privateKey.length < 32 || privateKey.length > 512) ||
                publicX == null || publicX.length != 32 || publicY == null || publicY.length != 32) {
            throw new IOException("Invalid passkey credential.");
        }
        if (deviceBound && backedUp) throw new IOException("A device-bound passkey cannot be backed up.");
        if (createdAt < 0 || createdAt > 253402300799999L || lastUsedAt < -1 || lastUsedAt > 253402300799999L)
            throw new IOException("Invalid passkey dates.");
        this.rpId = rpId; this.userName = userName; this.displayName = displayName;
        this.userId = userId.clone(); this.credentialId = credentialId.clone();
        this.privateKey = privateKey.clone(); this.publicX = publicX.clone(); this.publicY = publicY.clone();
        this.hardwareAlias = hardwareAlias;
        this.resident = resident; this.backedUp = backedUp;
        this.createdAt = createdAt; this.lastUsedAt = lastUsedAt;
    }

    static PasskeyCredential create(String rpId, String userName, String displayName, byte[] userId,
            boolean resident) throws GeneralSecurityException, IOException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair pair = generator.generateKeyPair();
        ECPublicKey publicKey = (ECPublicKey) pair.getPublic();
        byte[] id = new byte[32]; new SecureRandom().nextBytes(id);
        byte[] encoded = pair.getPrivate().getEncoded();
        try {
            return new PasskeyCredential(rpId, userName, displayName, userId, id, encoded,
                    coordinate(publicKey.getW().getAffineX()), coordinate(publicKey.getW().getAffineY()), resident,
                    false, System.currentTimeMillis(), 0, null);
        } finally { Arrays.fill(encoded, (byte) 0); }
    }

    static PasskeyCredential createDeviceBound(String rpId, String userName, String displayName, byte[] userId,
            boolean resident, HardwareCredentialProvider hardware) throws GeneralSecurityException, IOException {
        if (hardware == null) throw new GeneralSecurityException("Hardware key storage is unavailable.");
        HardwareCredentialProvider.CreatedKey created = hardware.create();
        boolean ok = false;
        try {
            byte[] id = new byte[32];
            new SecureRandom().nextBytes(id);
            PasskeyCredential cred = new PasskeyCredential(rpId, userName, displayName, userId, id, new byte[0],
                    created.publicX, created.publicY, resident, false, System.currentTimeMillis(), 0, created.alias);
            ok = true;
            return cred;
        } finally {
            if (!ok) {
                try { hardware.delete(created.alias); } catch (IOException | GeneralSecurityException ignored) { }
            }
        }
    }

    public String getRpId() { return rpId; }
    public String getUserName() { return userName; }
    public String getDisplayName() { return displayName; }
    public byte[] getCredentialId() { return credentialId.clone(); }
    public byte[] getUserId() { return userId.clone(); }
    public boolean isResident() { return resident; }
    public boolean isBackedUp() { return backedUp; }
    public boolean isDeviceBound() { return hardwareAlias != null; }
    public boolean isBackupEligible() { return hardwareAlias == null; }
    String getHardwareAlias() { return hardwareAlias; }
    /** UTC epoch milliseconds; zero means the creation date was not recorded. */
    public long getCreatedAt() { return createdAt; }
    /** UTC epoch milliseconds; zero means never used, -1 means legacy history is unknown. */
    public long getLastUsedAt() { return lastUsedAt; }
    void setLastUsedAt(long value) { lastUsedAt = value; }

    void mergeHistoryFrom(PasskeyCredential other) {
        if (createdAt == 0 || (other.createdAt > 0 && other.createdAt < createdAt)) createdAt = other.createdAt;
        if (lastUsedAt > 0 || other.lastUsedAt > 0) lastUsedAt = Math.max(lastUsedAt, other.lastUsedAt);
        else if (lastUsedAt == -1 || other.lastUsedAt == -1) lastUsedAt = -1;
    }

    byte[] sign(byte[] message) throws GeneralSecurityException { return sign(message, null); }

    byte[] sign(byte[] message, HardwareCredentialProvider provider) throws GeneralSecurityException {
        if (destroyed) throw new GeneralSecurityException("The passkey vault is locked.");
        if (hardwareAlias != null) {
            if (provider == null) throw new GeneralSecurityException("Device-bound signing is unavailable.");
            try { return provider.sign(hardwareAlias, message); }
            catch (IOException e) { throw new GeneralSecurityException("Device-bound signing failed.", e); }
        }
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(privateKey)));
        signer.update(message);
        return signer.sign();
    }

    Map<Object, Object> cosePublicKey() {
        Map<Object, Object> key = new LinkedHashMap<>();
        key.put(1L, 2L); key.put(3L, -7L); key.put(-1L, 1L);
        key.put(-2L, publicX.clone()); key.put(-3L, publicY.clone());
        return key;
    }

    Map<Object, Object> toRecord(boolean exported) throws IOException {
        if (destroyed) throw new IOException("The passkey vault is locked.");
        if (exported && hardwareAlias != null) throw new IOException("Device-bound passkeys cannot be exported.");
        Map<Object, Object> record = new LinkedHashMap<>();
        record.put(1L, rpId); record.put(2L, userName); record.put(3L, displayName);
        record.put(4L, userId.clone()); record.put(5L, credentialId.clone());
        record.put(6L, privateKey.clone()); record.put(7L, publicX.clone()); record.put(8L, publicY.clone());
        record.put(9L, resident); record.put(10L, backedUp || exported);
        record.put(11L, createdAt); record.put(12L, lastUsedAt);
        if (hardwareAlias != null) { record.put(13L, true); record.put(14L, hardwareAlias); }
        return record;
    }

    static PasskeyCredential fromRecord(Object object, boolean imported) throws IOException, GeneralSecurityException {
        if (!(object instanceof Map)) throw new IOException("Invalid passkey record.");
        Map<?, ?> record = (Map<?, ?>) object;
        if (record.size() != 10 && record.size() != 12 && record.size() != 14) throw new IOException("Invalid passkey record.");
        for (long i = 1; i <= record.size(); i++) if (!record.containsKey(i)) throw new IOException("Invalid passkey record.");
        try {
            if (!(record.get(9L) instanceof Boolean) || !(record.get(10L) instanceof Boolean)) throw new IOException("Invalid passkey flags.");
            boolean deviceBound = record.size() == 14;
            if (deviceBound && (imported || !Boolean.TRUE.equals(record.get(13L)) || !(record.get(14L) instanceof String)))
                throw new IOException("A device-bound passkey cannot be imported.");
            PasskeyCredential credential = new PasskeyCredential((String) record.get(1L), (String) record.get(2L),
                    (String) record.get(3L), (byte[]) record.get(4L), (byte[]) record.get(5L), (byte[]) record.get(6L),
                    (byte[]) record.get(7L), (byte[]) record.get(8L), (Boolean) record.get(9L),
                    deviceBound ? false : imported || (Boolean) record.get(10L), record.size() == 10 ? 0 : (Long) record.get(11L),
                    record.size() == 10 ? -1 : (Long) record.get(12L), deviceBound ? (String) record.get(14L) : null);
            boolean valid = false;
            try {
                if (deviceBound) {
                    KeyFactory.getInstance("EC").generatePublic(new java.security.spec.ECPublicKeySpec(
                            new java.security.spec.ECPoint(new BigInteger(1, credential.publicX),
                                    new BigInteger(1, credential.publicY)), p256()));
                    valid = true;
                    return credential;
                }
                ECPrivateKey privateKey = (ECPrivateKey) KeyFactory.getInstance("EC")
                        .generatePrivate(new PKCS8EncodedKeySpec(credential.privateKey));
                java.security.AlgorithmParameters named = java.security.AlgorithmParameters.getInstance("EC");
                named.init(new ECGenParameterSpec("secp256r1"));
                java.security.spec.ECParameterSpec expected = named.getParameterSpec(java.security.spec.ECParameterSpec.class);
                java.security.spec.ECParameterSpec actual = privateKey.getParams();
                if (!actual.getCurve().equals(expected.getCurve()) || !actual.getGenerator().equals(expected.getGenerator()) ||
                        !actual.getOrder().equals(expected.getOrder()) || actual.getCofactor() != expected.getCofactor() ||
                        privateKey.getS().signum() <= 0 || privateKey.getS().compareTo(expected.getOrder()) >= 0) {
                    throw new GeneralSecurityException("Unsupported passkey curve.");
                }
                java.security.PublicKey publicKey = KeyFactory.getInstance("EC").generatePublic(
                        new java.security.spec.ECPublicKeySpec(new java.security.spec.ECPoint(
                                new BigInteger(1, credential.publicX), new BigInteger(1, credential.publicY)), privateKey.getParams()));
                byte[] proof = credential.sign(new byte[]{'y', 'k', 'D', 'r', 'o', 'i', 'd'});
                Signature verifier = Signature.getInstance("SHA256withECDSA");
                verifier.initVerify(publicKey); verifier.update(new byte[]{'y', 'k', 'D', 'r', 'o', 'i', 'd'});
                if (!verifier.verify(proof)) throw new GeneralSecurityException("Passkey key pair does not match.");
                valid = true;
                return credential;
            } finally { if (!valid) credential.destroy(); }
        } catch (ClassCastException | NullPointerException e) { throw new IOException("Invalid passkey record."); }
        finally {
            Object secret = record.get(6L);
            if (secret instanceof byte[]) Arrays.fill((byte[]) secret, (byte) 0);
        }
    }

    PasskeyCredential withBackedUp() throws IOException {
        return new PasskeyCredential(rpId, userName, displayName, userId, credentialId, privateKey, publicX, publicY,
                resident, hardwareAlias == null, createdAt, lastUsedAt, hardwareAlias);
    }

    boolean sameCredential(PasskeyCredential other) {
        return rpId.equals(other.rpId) && userName.equals(other.userName) && displayName.equals(other.displayName) &&
                resident == other.resident && MessageDigest.isEqual(userId, other.userId) &&
                MessageDigest.isEqual(credentialId, other.credentialId) && MessageDigest.isEqual(privateKey, other.privateKey) &&
                MessageDigest.isEqual(publicX, other.publicX) && MessageDigest.isEqual(publicY, other.publicY) &&
                java.util.Objects.equals(hardwareAlias, other.hardwareAlias);
    }

    void destroy() { destroyed = true; Arrays.fill(privateKey, (byte) 0); }

    static void validateRpId(String rpId) throws IOException {
        validateText(rpId, 253, false);
        if (!rpId.equals(rpId.toLowerCase(java.util.Locale.ROOT)) || rpId.startsWith(".") || rpId.endsWith(".") ||
                !rpId.matches("[a-z0-9.-]+") || rpId.contains("..")) throw new IOException("Invalid relying party identifier.");
        for (String label : rpId.split("\\.")) if (label.length() > 63 || label.startsWith("-") || label.endsWith("-")) {
            throw new IOException("Invalid relying party identifier.");
        }
    }

    static void validateText(String text, int maxBytes, boolean emptyAllowed) throws IOException {
        if (text == null || (!emptyAllowed && text.isEmpty()) || text.getBytes(StandardCharsets.UTF_8).length > maxBytes) {
            throw new IOException("Invalid passkey text.");
        }
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (Character.isISOControl(c) || c == '\u202a' || c == '\u202b' || c == '\u202c' || c == '\u202d' ||
                    c == '\u202e' || (c >= '\u2066' && c <= '\u2069')) throw new IOException("Invalid passkey text.");
        }
    }

    private static byte[] coordinate(BigInteger number) {
        byte[] encoded = number.toByteArray();
        byte[] result = new byte[32];
        System.arraycopy(encoded, Math.max(0, encoded.length - 32), result, Math.max(0, 32 - encoded.length),
                Math.min(32, encoded.length));
        return result;
    }

    private static java.security.spec.ECParameterSpec p256() throws GeneralSecurityException {
        java.security.AlgorithmParameters named = java.security.AlgorithmParameters.getInstance("EC");
        named.init(new ECGenParameterSpec("secp256r1"));
        return named.getParameterSpec(java.security.spec.ECParameterSpec.class);
    }
}
