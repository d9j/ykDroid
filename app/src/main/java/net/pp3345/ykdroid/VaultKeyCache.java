package net.pp3345.ykdroid;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/** Session-owned derived keys. Persist only inside the device-authenticated Keystore envelope. */
public final class VaultKeyCache implements AutoCloseable {
    public static final int MASTER=0, PASSKEYS=1, PROFILES=2;
    private static final int ENTRY_SIZE=81, SIZE=3*ENTRY_SIZE;
    private final byte[][] entries=new byte[3][];
    private boolean closed;

    public byte[] derive(int store,char[] password,byte[] salt) throws GeneralSecurityException {
        if(store<0 || store>=3 || salt.length!=16) throw new GeneralSecurityException("Invalid key cache request");
        MessageDigest digest=MessageDigest.getInstance("SHA-256");
        for(char c:password) { digest.update((byte)(c>>>8)); digest.update((byte)c); }
        byte[] tag=digest.digest(), key=null;
        try {
            synchronized(this) {
                if(closed) throw new GeneralSecurityException("Key cache is closed");
                byte[] entry=entries[store];
                if(entry!=null && matches(entry,0,salt) && matches(entry,16,tag))
                    return Arrays.copyOfRange(entry,48,80);
            }
            PBEKeySpec spec=new PBEKeySpec(password,salt,1400000,256);
            try { key=SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1").generateSecret(spec).getEncoded(); }
            finally { spec.clearPassword(); }
            synchronized(this) {
                if(closed) throw new GeneralSecurityException("Key cache is closed");
                wipe(entries[store]);
                entries[store]=ByteBuffer.allocate(80).put(salt).put(tag).put(key).array();
            }
            byte[] result=key; key=null; return result;
        } finally { wipe(tag); wipe(key); }
    }
    private static boolean matches(byte[] entry,int offset,byte[] value) {
        int difference=0;
        for(int i=0;i<value.length;i++) difference|=entry[offset+i]^value[i];
        return difference==0;
    }
    synchronized byte[] encode() throws IOException {
        if(closed) throw new IOException("Key cache is closed");
        ByteBuffer output=ByteBuffer.allocate(SIZE);
        for(byte[] entry:entries) {
            output.put((byte)(entry==null?0:1));
            output.put(entry==null?new byte[80]:entry);
        }
        return output.array();
    }
    static VaultKeyCache decode(byte[] bytes) throws IOException {
        if(bytes.length!=SIZE) throw new IOException("Invalid device keys");
        VaultKeyCache cache=new VaultKeyCache();
        try {
            ByteBuffer input=ByteBuffer.wrap(bytes);
            for(int i=0;i<3;i++) {
                byte present=input.get();
                if(present!=0 && present!=1) throw new IOException("Invalid device key entry");
                byte[] entry=new byte[80]; input.get(entry);
                if(present==1) cache.entries[i]=entry; else wipe(entry);
            }
            return cache;
        } catch(IOException | RuntimeException error) { cache.close(); throw error; }
    }
    synchronized VaultKeyCache copy() throws IOException {
        byte[] encoded=encode();
        try { return decode(encoded); } finally { wipe(encoded); }
    }
    @Override public synchronized void close() {
        for(int i=0;i<3;i++) { wipe(entries[i]); entries[i]=null; }
        closed=true;
    }
    private static void wipe(byte[] value) { if(value!=null) Arrays.fill(value,(byte)0); }
}
