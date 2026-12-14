package net.pp3345.ykdroid;

import android.app.KeyguardManager;
import android.content.Context;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.AtomicFile;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** Device-local convenience unlock. The system PIN is never received or stored by this app. */
final class DeviceUnlockStore {
    private static final String ALIAS="ykdroid.device-unlock.v1";
    private static final byte[] AAD={89,75,68,80,73,78,0,1};
    private final AtomicFile file;
    DeviceUnlockStore(Context context) {
        file=new AtomicFile(new File(context.getNoBackupFilesDir(),"device-unlock.vault"));
    }
    static boolean supported(Context context) {
        KeyguardManager manager=(KeyguardManager)context.getSystemService(Context.KEYGUARD_SERVICE);
        return Build.VERSION.SDK_INT>=30 && manager!=null && manager.isDeviceSecure();
    }
    boolean enabled() { return file.getBaseFile().exists() || new File(file.getBaseFile()+".bak").exists(); }
    private static KeyStore keyStore() throws GeneralSecurityException,IOException {
        KeyStore store=KeyStore.getInstance("AndroidKeyStore"); store.load(null); return store;
    }
    synchronized void prepare() throws GeneralSecurityException,IOException {
        if(Build.VERSION.SDK_INT<30) throw new IOException("Phone unlock requires Android 11 or later.");
        // Enabling is explicit and follows master-password authentication. Replace invalidated keys.
        clear();
        KeyGenerator generator=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(ALIAS,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(60,KeyProperties.AUTH_DEVICE_CREDENTIAL|KeyProperties.AUTH_BIOMETRIC_STRONG)
                .setInvalidatedByBiometricEnrollment(false).build());
        generator.generateKey();
    }
    private static SecretKey key() throws GeneralSecurityException,IOException {
        SecretKey key=(SecretKey)keyStore().getKey(ALIAS,null);
        if(key==null) throw new IOException("Enable phone unlock again using your master password.");
        return key;
    }
    synchronized DeviceUnlockData load() throws GeneralSecurityException,IOException {
        byte[] bytes=null,plain=null;
        try(FileInputStream input=file.openRead()) {
            long length=input.getChannel().size();
            if(length<36 || length>4096) throw new IOException("Invalid device unlock file.");
            bytes=new byte[(int)length]; new java.io.DataInputStream(input).readFully(bytes);
            if(input.read()!=-1) throw new IOException("Device unlock file changed.");
            if(!Arrays.equals(AAD,Arrays.copyOf(bytes,8))) throw new IOException("Invalid device unlock format.");
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE,key(),new GCMParameterSpec(128,Arrays.copyOfRange(bytes,8,20)));
            cipher.updateAAD(AAD); plain=cipher.doFinal(bytes,20,bytes.length-20);
            return DeviceUnlockData.decode(plain);
        } finally { wipe(bytes); wipe(plain); }
    }
    synchronized void save(DeviceUnlockData data,MasterPasswordStore.CommitCheck authorized) throws GeneralSecurityException,IOException {
        byte[] plain=null,ciphertext=null,bytes=null; FileOutputStream output=null;
        try {
            authorized.check(); plain=data.encode();
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE,key()); cipher.updateAAD(AAD);
            ciphertext=cipher.doFinal(plain);
            bytes=ByteBuffer.allocate(20+ciphertext.length).put(AAD).put(cipher.getIV()).put(ciphertext).array();
            output=file.startWrite(); output.write(bytes); output.getFD().sync();
            authorized.check(); file.finishWrite(output); output=null;
        } finally {
            if(output!=null) file.failWrite(output);
            wipe(plain); wipe(ciphertext); wipe(bytes);
        }
    }
    synchronized void clear() throws GeneralSecurityException,IOException {
        keyStore().deleteEntry(ALIAS); file.delete();
        if(enabled()) throw new IOException("Could not remove phone unlock data.");
    }
    private static void wipe(byte[] value) { if(value!=null) Arrays.fill(value,(byte)0); }
}
