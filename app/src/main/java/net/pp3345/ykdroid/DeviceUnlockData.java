package net.pp3345.ykdroid;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Arrays;

/** Sensitive plaintext, owned by one worker and never saved outside a Keystore envelope. */
final class DeviceUnlockData implements AutoCloseable {
    final char[] password;
    final byte[] binding;
    final VaultKeyCache keys;
    DeviceUnlockData(char[] password,byte[] binding,VaultKeyCache keys) {
        this.password=password; this.binding=binding; this.keys=keys;
    }
    byte[] encode() throws IOException {
        byte[] cache=keys.encode();
        try {
            ByteBuffer output=ByteBuffer.allocate(4+32+4+password.length*2+cache.length);
            output.putInt(1).put(binding).putInt(password.length);
            for(char c:password) output.putChar(c);
            return output.put(cache).array();
        } finally { Arrays.fill(cache,(byte)0); }
    }
    static DeviceUnlockData decode(byte[] bytes) throws IOException {
        char[] password=null; byte[] cache=null;
        try {
            ByteBuffer input=ByteBuffer.wrap(bytes);
            if(input.getInt()!=1) throw new IOException("Unsupported device unlock data");
            byte[] binding=new byte[32]; input.get(binding);
            int count=input.getInt();
            if(count<1 || count>1024 || input.remaining()!=count*2+243) throw new IOException("Invalid device unlock data");
            password=new char[count]; for(int i=0;i<count;i++) password[i]=input.getChar();
            cache=new byte[input.remaining()]; input.get(cache);
            DeviceUnlockData result=new DeviceUnlockData(password,binding,VaultKeyCache.decode(cache));
            password=null; return result;
        } catch(RuntimeException error) { throw new IOException("Invalid device unlock data",error); }
        finally { if(password!=null) Arrays.fill(password,'\0'); if(cache!=null) Arrays.fill(cache,(byte)0); }
    }
    @Override public void close() { Arrays.fill(password,'\0'); Arrays.fill(binding,(byte)0); keys.close(); }
}
