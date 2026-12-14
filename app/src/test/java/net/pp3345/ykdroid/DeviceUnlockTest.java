package net.pp3345.ykdroid;

import net.pp3345.ykdroid.backup.BackupCodec;
import net.pp3345.ykdroid.backup.HmacProfile;
import net.pp3345.ykdroid.fido.PasskeyVault;
import org.junit.After;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Collections;
import static org.junit.Assert.*;

public class DeviceUnlockTest {
    @Rule public TemporaryFolder temporary=new TemporaryFolder();
    private static final char[] PASSWORD="master!23".toCharArray();
    private SharedVault shared;
    private static class Profiles implements SharedVault.ProfileStore {
        byte[] bytes; Runnable onRead;
        public boolean exists() { return bytes!=null; }
        public byte[] readEncrypted() { if(onRead!=null) onRead.run(); return bytes.clone(); }
        public void saveEncrypted(byte[] value) { bytes=value.clone(); }
    }
    @After public void cleanup() { if(shared!=null) shared.lock(); VaultSession.lock(); }
    @Test public void restartUnlocksBothStoresAndRefreshesChangedProfileSalt() throws Exception {
        File directory=temporary.newFolder(); Profiles profiles=new Profiles();
        PasskeyVault passkeys=new PasskeyVault(directory);
        shared=new SharedVault(new MasterPasswordStore(directory),passkeys,profiles);
        shared.setup(PASSWORD,null,null);
        byte[] encoded;
        try(DeviceUnlockData data=shared.deviceUnlockData()) { encoded=data.encode(); }
        shared.lock();
        shared=new SharedVault(new MasterPasswordStore(directory),passkeys,profiles);
        try(DeviceUnlockData data=DeviceUnlockData.decode(encoded)) {
            shared.unlockWithDevice(data);
            assertTrue(shared.isUnlocked()); assertTrue(passkeys.isUnlocked()); assertTrue(VaultSession.isUnlocked());
            assertArrayEquals(PASSWORD,shared.password());
            char[] localPassword=VaultSession.password();
            HmacProfile added=HmacProfile.generate("New key",2,true); byte[] secret=added.getSecret();
            try {
                profiles.bytes=BackupCodec.encrypt(Collections.singletonList(added),localPassword);
                shared.lock(); shared.unlockWithDevice(data);
                assertArrayEquals(secret,VaultSession.profiles().get(0).getSecret());
                try(DeviceUnlockData refreshed=shared.deviceUnlockData()) {
                    shared.lock(); shared.unlockWithDevice(refreshed);
                    assertArrayEquals(secret,VaultSession.profiles().get(0).getSecret());
                }
            } finally { added.destroy(); Arrays.fill(secret,(byte)0); Arrays.fill(localPassword,'\0'); }
        } finally { Arrays.fill(encoded,(byte)0); }
    }
    @Test public void cachedKeysNeverBypassFileAuthenticationOrCancellation() throws Exception {
        File directory=temporary.newFolder(); Profiles profiles=new Profiles(); PasskeyVault passkeys=new PasskeyVault(directory);
        shared=new SharedVault(new MasterPasswordStore(directory),passkeys,profiles); shared.setup(PASSWORD,null,null);
        try(DeviceUnlockData data=shared.deviceUnlockData()) {
            shared.lock(); byte[] intact=profiles.bytes.clone(); profiles.bytes[profiles.bytes.length-1]^=1;
            assertThrows(IOException.class,()->shared.unlockWithDevice(data)); assertLocked(passkeys);
            profiles.bytes=intact;
            File file=new File(directory,"passkeys.vault"); byte[] original=Files.readAllBytes(file.toPath());
            byte[] damaged=original.clone(); damaged[damaged.length-1]^=1; Files.write(file.toPath(),damaged);
            assertThrows(IOException.class,()->shared.unlockWithDevice(data)); assertLocked(passkeys);
            Files.write(file.toPath(),original);
            profiles.onRead=()->shared.invalidate();
            assertThrows(IOException.class,()->shared.unlockWithDevice(data)); assertLocked(passkeys);
            profiles.onRead=null; shared.unlockWithDevice(data); assertTrue(shared.isUnlocked());
        }
    }
    @Test public void changedMasterRejectsOldDeviceBundleButNewPasswordWorks() throws Exception {
        File directory=temporary.newFolder(); Profiles profiles=new Profiles(); PasskeyVault passkeys=new PasskeyVault(directory);
        MasterPasswordStore master=new MasterPasswordStore(directory,(source,target)->Files.move(source.toPath(),target.toPath(),
                StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING));
        shared=new SharedVault(master,passkeys,profiles); shared.setup(PASSWORD,null,null);
        try(DeviceUnlockData data=shared.deviceUnlockData()) {
            shared.changePassword(PASSWORD,"updated!23".toCharArray(),()->{});
            assertThrows(IOException.class,()->shared.unlockWithDevice(data)); assertLocked(passkeys);
            shared.unlock("updated!23".toCharArray()); assertTrue(shared.isUnlocked());
        }
    }
    @Test public void devicePayloadIsBoundedAndOwnedSecretsAreErased() throws Exception {
        VaultKeyCache keys=new VaultKeyCache();
        DeviceUnlockData source=new DeviceUnlockData(PASSWORD.clone(),new byte[32],keys);
        byte[] bytes=source.encode();
        try(DeviceUnlockData decoded=DeviceUnlockData.decode(bytes)) { assertArrayEquals(PASSWORD,decoded.password); }
        byte[] trailing=Arrays.copyOf(bytes,bytes.length+1);
        assertThrows(IOException.class,()->DeviceUnlockData.decode(trailing));
        assertThrows(IOException.class,()->DeviceUnlockData.decode(new byte[4]));
        bytes[0]=1; assertThrows(IOException.class,()->DeviceUnlockData.decode(bytes));
        source.close(); assertArrayEquals(new char[PASSWORD.length],source.password);
        assertThrows(IOException.class,keys::encode);
    }
    @Test public void cacheSeparatesPasswordSaltAndStoreAndCannotReopenAfterClose() throws Exception {
        VaultKeyCache keys=new VaultKeyCache(); byte[] salt=new byte[16];
        byte[] first=keys.derive(VaultKeyCache.MASTER,PASSWORD,salt);
        assertArrayEquals(first,keys.derive(VaultKeyCache.MASTER,PASSWORD,salt));
        assertFalse(Arrays.equals(first,keys.derive(VaultKeyCache.MASTER,"different".toCharArray(),salt)));
        salt[0]=1; assertFalse(Arrays.equals(first,keys.derive(VaultKeyCache.MASTER,PASSWORD,salt)));
        assertArrayEquals(first,keys.derive(VaultKeyCache.PROFILES,PASSWORD,new byte[16]));
        try(VaultKeyCache copy=keys.copy()) {
            keys.close(); assertArrayEquals(first,copy.derive(VaultKeyCache.PROFILES,PASSWORD,new byte[16]));
            assertThrows(GeneralSecurityException.class,()->keys.derive(VaultKeyCache.PROFILES,PASSWORD,new byte[16]));
        }
        Arrays.fill(first,(byte)0);
    }
    private void assertLocked(PasskeyVault passkeys) {
        assertFalse(shared.isUnlocked()); assertFalse(passkeys.isUnlocked()); assertFalse(VaultSession.isUnlocked());
    }
}
