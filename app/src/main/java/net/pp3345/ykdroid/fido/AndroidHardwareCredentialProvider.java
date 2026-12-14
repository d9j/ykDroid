package net.pp3345.ykdroid.fido;

import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import java.io.IOException;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;

/** Android Keystore (TEE/StrongBox) provider for non-exportable device-bound (BE=0) FIDO2 keys. */
public final class AndroidHardwareCredentialProvider implements HardwareCredentialProvider {
    static final String PREFIX = "ykdroid.fido.";
    private final SecureRandom random = new SecureRandom();

    @Override
    public CreatedKey create() throws IOException, GeneralSecurityException {
        if (Build.VERSION.SDK_INT < 23) {
            throw new GeneralSecurityException("Android Keystore EC key generation requires Android 6 or later.");
        }
        String alias = generateAlias();
        validateAlias(alias);
        KeyPairGenerator generator = KeyPairGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
        KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .build();
        generator.initialize(spec);
        KeyPair pair = generator.generateKeyPair();
        ECPublicKey pub = (ECPublicKey) pair.getPublic();
        return new CreatedKey(alias, coordinate(pub.getW().getAffineX()), coordinate(pub.getW().getAffineY()));
    }

    @Override
    public byte[] sign(String alias, byte[] message) throws IOException, GeneralSecurityException {
        validateAlias(alias);
        if (message == null || message.length == 0 || message.length > CtapAuthenticator.MAX_MESSAGE_SIZE + 64)
            throw new IOException("Invalid hardware signing request.");
        java.security.Key key = keyStore().getKey(alias, null);
        if (!(key instanceof java.security.PrivateKey)) throw new GeneralSecurityException("Device-bound key is unavailable.");
        Signature signature = Signature.getInstance("SHA256withECDSA");
        signature.initSign((java.security.PrivateKey) key);
        signature.update(message);
        return signature.sign();
    }

    @Override
    public boolean contains(String alias) throws IOException, GeneralSecurityException {
        validateAlias(alias);
        return keyStore().containsAlias(alias);
    }

    @Override
    public void delete(String alias) throws IOException, GeneralSecurityException {
        validateAlias(alias);
        KeyStore store = keyStore();
        if (store.containsAlias(alias)) store.deleteEntry(alias);
    }

    @Override
    public void deleteAll() throws IOException, GeneralSecurityException {
        KeyStore store = keyStore();
        Enumeration<String> aliases = store.aliases();
        List<String> owned = new ArrayList<>();
        while (aliases.hasMoreElements()) {
            String alias = aliases.nextElement();
            if (alias.startsWith(PREFIX)) owned.add(alias);
        }
        for (String alias : owned) store.deleteEntry(alias);
    }

    private String generateAlias() {
        byte[] bytes = new byte[16];
        random.nextBytes(bytes);
        StringBuilder sb = new StringBuilder(PREFIX.length() + 32);
        sb.append(PREFIX);
        for (byte b : bytes) sb.append(String.format(Locale.US, "%02x", b & 0xff));
        return sb.toString();
    }

    private static byte[] coordinate(BigInteger value) {
        byte[] raw = value.toByteArray();
        byte[] result = new byte[32];
        int src = Math.max(0, raw.length - 32);
        int len = Math.min(32, raw.length);
        System.arraycopy(raw, src, result, 32 - len, len);
        return result;
    }

    private static KeyStore keyStore() throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        return store;
    }

    static void validateAlias(String alias) throws IOException {
        if (alias == null || !alias.matches("ykdroid\\.fido\\.[0-9a-f]{32}"))
            throw new IOException("Invalid device-bound key reference.");
    }
}
