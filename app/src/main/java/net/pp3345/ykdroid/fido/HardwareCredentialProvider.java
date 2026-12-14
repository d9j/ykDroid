package net.pp3345.ykdroid.fido;

import java.io.IOException;
import java.security.GeneralSecurityException;

/** Legacy operations for device-bound records created by an earlier experimental build. */
public interface HardwareCredentialProvider {
    byte[] sign(String alias, byte[] message) throws IOException, GeneralSecurityException;
    boolean contains(String alias) throws IOException, GeneralSecurityException;
    void delete(String alias) throws IOException, GeneralSecurityException;
    void deleteAll() throws IOException, GeneralSecurityException;
}
