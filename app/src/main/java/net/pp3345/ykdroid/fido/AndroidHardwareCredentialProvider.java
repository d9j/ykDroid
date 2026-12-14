package net.pp3345.ykdroid.fido;

import android.annotation.TargetApi;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.Signature;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;

/** Access and cleanup for device-bound keys created by an earlier experimental build. */
@TargetApi(31)
public final class AndroidHardwareCredentialProvider implements HardwareCredentialProvider {
    static final String PREFIX = "ykdroid.fido.";

    @Override public byte[] sign(String alias, byte[] message) throws IOException, GeneralSecurityException {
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

    @Override public boolean contains(String alias) throws IOException, GeneralSecurityException {
        validateAlias(alias);
        return keyStore().containsAlias(alias);
    }

    @Override public void delete(String alias) throws IOException, GeneralSecurityException {
        validateAlias(alias);
        KeyStore store = keyStore();
        if (store.containsAlias(alias)) store.deleteEntry(alias);
    }

    @Override public void deleteAll() throws IOException, GeneralSecurityException {
        KeyStore store = keyStore();
        Enumeration<String> aliases = store.aliases();
        List<String> owned = new ArrayList<>();
        while (aliases.hasMoreElements()) {
            String alias = aliases.nextElement();
            if (alias.startsWith(PREFIX)) owned.add(alias);
        }
        for (String alias : owned) store.deleteEntry(alias);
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
