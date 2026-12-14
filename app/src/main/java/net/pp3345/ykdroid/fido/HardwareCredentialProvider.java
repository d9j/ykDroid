package net.pp3345.ykdroid.fido;

import java.io.IOException;
import java.security.GeneralSecurityException;

/** Hardware-backed Android Keystore operations for device-bound (BE=0) security-key credentials. */
public interface HardwareCredentialProvider {
    final class CreatedKey {
        public final String alias;
        public final byte[] publicX;
        public final byte[] publicY;

        public CreatedKey(String alias, byte[] publicX, byte[] publicY) {
            this.alias = alias;
            this.publicX = publicX.clone();
            this.publicY = publicY.clone();
        }
    }

    CreatedKey create() throws IOException, GeneralSecurityException;
    byte[] sign(String alias, byte[] message) throws IOException, GeneralSecurityException;
    boolean contains(String alias) throws IOException, GeneralSecurityException;
    void delete(String alias) throws IOException, GeneralSecurityException;
    void deleteAll() throws IOException, GeneralSecurityException;
}
