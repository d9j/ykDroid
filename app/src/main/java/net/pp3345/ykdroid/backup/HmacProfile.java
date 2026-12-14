package net.pp3345.ykdroid.backup;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.UUID;

/** A recoverable HMAC-SHA1 slot configuration. Variable-length challenges are always enabled. */
public final class HmacProfile {
    public static final int SECRET_LENGTH = 20;
    public static final int MAX_LABEL_LENGTH = 128;
    static final int MAX_LABEL_BYTES = 512;
    static final int MAX_ID_BYTES = 128;

    private final String id;
    private final String label;
    private final int slot;
    private final boolean touchRequired;
    private final byte[] secret;
    private final long createdAt;
    private boolean destroyed;

    public HmacProfile(String id, String label, int slot, boolean touchRequired,
                       byte[] secret, long createdAt) {
        validateText(id, "Profile identifier", MAX_ID_BYTES, MAX_ID_BYTES);
        validateText(label, "Profile name", MAX_LABEL_LENGTH, MAX_LABEL_BYTES);
        if (slot != 1 && slot != 2) {
            throw new IllegalArgumentException("Choose slot 1 or slot 2.");
        }
        if (secret == null || secret.length != SECRET_LENGTH) {
            throw new IllegalArgumentException("An HMAC-SHA1 secret must contain exactly 20 bytes.");
        }
        if (createdAt < 0) {
            throw new IllegalArgumentException("Profile creation time must not be negative.");
        }
        this.id = id;
        this.label = label;
        this.slot = slot;
        this.touchRequired = touchRequired;
        this.secret = secret.clone();
        this.createdAt = createdAt;
    }

    public static HmacProfile generate(String label, int slot, boolean touchRequired) {
        byte[] secret = new byte[SECRET_LENGTH];
        new SecureRandom().nextBytes(secret);
        try {
            return new HmacProfile(UUID.randomUUID().toString(), label == null ? null : label.trim(),
                    slot, touchRequired, secret, System.currentTimeMillis());
        } finally {
            Arrays.fill(secret, (byte) 0);
        }
    }

    public String getId() { return id; }
    public String getLabel() { return label; }
    public int getSlot() { return slot; }
    public boolean isTouchRequired() { return touchRequired; }
    public long getCreatedAt() { return createdAt; }

    public synchronized byte[] getSecret() {
        if (destroyed) {
            throw new IllegalStateException("This profile is locked. Unlock the vault again.");
        }
        return secret.clone();
    }

    /** Erases the session's secret. Metadata stays readable; this method is idempotent. */
    public synchronized void destroy() {
        Arrays.fill(secret, (byte) 0);
        destroyed = true;
    }

    private static void validateText(String value, String field, int maxChars, int maxBytes) {
        if (value == null || value.trim().length() == 0 || value.length() > maxChars) {
            throw new IllegalArgumentException(field + " must contain 1 to " + maxChars + " characters.");
        }
        for (int i = 0; i < value.length(); i++) {
            if (Character.isISOControl(value.charAt(i))) {
                throw new IllegalArgumentException(field + " cannot contain control characters.");
            }
        }
        ByteBuffer encoded = null;
        try {
            encoded = StandardCharsets.UTF_8.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(value));
            if (encoded.remaining() > maxBytes) {
                throw new IllegalArgumentException(field + " is too long when encoded as UTF-8.");
            }
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException(field + " contains invalid Unicode.", e);
        } finally {
            if (encoded != null && encoded.hasArray()) {
                Arrays.fill(encoded.array(), (byte) 0);
            }
        }
    }
}
