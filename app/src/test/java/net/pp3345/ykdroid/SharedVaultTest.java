package net.pp3345.ykdroid;

import org.junit.After;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import net.pp3345.ykdroid.backup.BackupCodec;
import net.pp3345.ykdroid.backup.HmacProfile;
import net.pp3345.ykdroid.fido.Cbor;
import net.pp3345.ykdroid.fido.CtapAuthenticator;
import net.pp3345.ykdroid.fido.PasskeyVault;
import static org.junit.Assert.*;
import static org.mockito.Mockito.*;

public class SharedVaultTest {
    @Rule public TemporaryFolder temporary=new TemporaryFolder();
    private static final char[] MASTER="one master password for both".toCharArray();
    private SharedVault shared;
    @After public void cleanup() { if(shared!=null) { shared.invalidate(); shared.lock(); } VaultSession.lock(); }
    private static class Profiles implements SharedVault.ProfileStore {
        byte[] bytes; Runnable afterSave; boolean failSave;
        @Override public boolean exists() { return bytes!=null; }
        @Override public byte[] readEncrypted() { return bytes.clone(); }
        @Override public void saveEncrypted(byte[] value) throws IOException {
            if(failSave) throw new IOException("Simulated storage failure");
            bytes=value.clone(); if(afterSave!=null) afterSave.run();
        }
    }
    @Test public void oneMasterUnlocksLegacyCredentialsAfterRestartAndExportsBothWithIt() throws Exception {
        File directory=temporary.newFolder(); PasskeyVault passkeys=new PasskeyVault(directory);
        char[] oldPasskeys="old passkey password".toCharArray(), oldProfiles="old profiles password".toCharArray();
        passkeys.enroll(oldPasskeys);
        Map<Object,Object> request=new LinkedHashMap<>();
        request.put(1L,new byte[32]); request.put(2L,Collections.singletonMap("id","example.com"));
        Map<Object,Object> user=new LinkedHashMap<>(); user.put("id",new byte[]{1}); user.put("name","alice"); request.put(3L,user);
        Map<Object,Object> algorithm=new LinkedHashMap<>(); algorithm.put("type","public-key"); algorithm.put("alg",-7L);
        request.put(4L,Collections.singletonList(algorithm)); request.put(7L,Collections.singletonMap("rk",true));
        byte[] body=Cbor.encode(request); byte[] command=new byte[body.length+1]; command[0]=1; System.arraycopy(body,0,command,1,body.length);
        CtapAuthenticator authenticator=new CtapAuthenticator(passkeys);
        assertEquals(0,authenticator.handle(command,CtapAuthenticator.Approval.afterSystemDeviceAuthentication(command))[0]);
        byte[] credentialId=passkeys.listCredentials().get(0).getCredentialId(); passkeys.lock();
        byte[] originalPasskeys=Files.readAllBytes(new File(directory,"passkeys.vault").toPath());
        HmacProfile profile=HmacProfile.generate("KeePass",2,true); byte[] secret=profile.getSecret();
        Profiles profiles=new Profiles(); profiles.bytes=BackupCodec.encrypt(Collections.singletonList(profile),oldProfiles); profile.destroy();
        byte[] originalProfiles=profiles.bytes.clone();
        MasterPasswordStore master=new MasterPasswordStore(directory);
        shared=new SharedVault(master,passkeys,profiles);
        assertThrows(IOException.class,()->shared.setup(MASTER,oldPasskeys,"incorrect old password".toCharArray()));
        assertFalse(master.exists()); assertFalse(shared.isUnlocked()); assertFalse(passkeys.isUnlocked()); assertFalse(VaultSession.isUnlocked());
        assertArrayEquals(originalPasskeys,Files.readAllBytes(new File(directory,"passkeys.vault").toPath())); assertArrayEquals(originalProfiles,profiles.bytes);
        shared.setup(MASTER,oldPasskeys,oldProfiles);
        assertTrue(shared.isUnlocked()); assertTrue(VaultSession.isUnlocked());
        assertArrayEquals(credentialId,passkeys.listCredentials().get(0).getCredentialId());
        assertArrayEquals(originalPasskeys,Files.readAllBytes(new File(directory,"passkeys.vault").toPath())); assertArrayEquals(originalProfiles,profiles.bytes);
        byte[] backup=shared.exportProfiles(); List<HmacProfile> restored=BackupCodec.decrypt(backup,MASTER);
        assertArrayEquals(secret,restored.get(0).getSecret()); for(HmacProfile entry:restored) entry.destroy();
        char[] cached=shared.password(); byte[] passkeyBackup=passkeys.exportBackup(cached); Arrays.fill(cached,'\0');
        PasskeyVault other=new PasskeyVault(temporary.newFolder()); other.enroll("other local vault password".toCharArray());
        assertEquals(1,other.importBackup(passkeyBackup,MASTER)); assertArrayEquals(credentialId,other.listCredentials().get(0).getCredentialId()); other.lock();
        shared.invalidate(); shared.lock(); assertThrows(IOException.class,shared::password);
        shared=new SharedVault(new MasterPasswordStore(directory),new PasskeyVault(directory),profiles);
        assertThrows(IOException.class,()->shared.unlock("incorrect master password".toCharArray())); assertFalse(VaultSession.isUnlocked());
        shared.unlock(MASTER); assertTrue(shared.isUnlocked()); assertArrayEquals(secret,VaultSession.profiles().get(0).getSecret());
        Arrays.fill(secret,(byte)0);
    }
    @Test public void expiredSetupCannotReviveSessionAndCommittedMetadataAllowsRetry() throws Exception {
        File directory=temporary.newFolder(); PasskeyVault passkeys=new PasskeyVault(directory); Profiles profiles=new Profiles();
        shared=new SharedVault(new MasterPasswordStore(directory),passkeys,profiles);
        profiles.afterSave=()->shared.invalidate();
        assertThrows(IOException.class,()->shared.setup(MASTER,null,null));
        assertFalse(shared.isUnlocked()); assertFalse(passkeys.isUnlocked()); assertFalse(VaultSession.isUnlocked());
        profiles.afterSave=null; shared.unlock(MASTER);
        assertTrue(shared.isUnlocked()); assertTrue(passkeys.isUnlocked()); assertTrue(VaultSession.isUnlocked());
    }

    @Test public void restoresEitherDamagedStoreWhileLockedAndPreservesTheOther() throws Exception {
        File directory=temporary.newFolder(); PasskeyVault passkeys=new PasskeyVault(directory); Profiles profiles=new Profiles();
        char[] oldPassword="old backup password".toCharArray();
        HmacProfile profile=HmacProfile.generate("Recovery",2,true); byte[] secret=profile.getSecret();
        profiles.bytes=BackupCodec.encrypt(Collections.singletonList(profile),oldPassword); profile.destroy();
        byte[] profileBackup=profiles.bytes.clone();
        shared=new SharedVault(new MasterPasswordStore(directory),passkeys,profiles);
        shared.setup(MASTER,null,oldPassword);
        byte[] passkeyBackup=passkeys.exportBackup(oldPassword);
        shared.invalidate(); shared.lock();
        File passkeyFile=new File(directory,"passkeys.vault");
        byte[] originalPasskeys=Files.readAllBytes(passkeyFile.toPath());
        profiles.bytes[profiles.bytes.length-1]^=1;
        assertThrows(IOException.class,()->shared.unlock(MASTER));
        shared.restore(SharedVault.BackupKind.PROFILES,MASTER,profileBackup,oldPassword);
        assertFalse(shared.isUnlocked()); assertFalse(passkeys.isUnlocked()); assertFalse(VaultSession.isUnlocked());
        assertArrayEquals(originalPasskeys,Files.readAllBytes(passkeyFile.toPath()));
        shared.unlock(MASTER); assertArrayEquals(secret,VaultSession.profiles().get(0).getSecret());
        shared.invalidate(); shared.lock();
        byte[] originalProfiles=profiles.bytes.clone();
        byte[] damaged=originalPasskeys.clone(); damaged[damaged.length-1]^=1; Files.write(passkeyFile.toPath(),damaged);
        shared.restore(SharedVault.BackupKind.PASSKEYS,MASTER,passkeyBackup,oldPassword);
        assertArrayEquals(originalProfiles,profiles.bytes); assertFalse(shared.isUnlocked());
        shared.unlock(MASTER); assertTrue(passkeys.isUnlocked()); assertArrayEquals(secret,VaultSession.profiles().get(0).getSecret());
        shared.invalidate(); shared.lock();
        // Recovery must also work if neither store can currently open.
        Files.write(passkeyFile.toPath(),damaged); profiles.bytes[profiles.bytes.length-1]^=1;
        shared.restore(SharedVault.BackupKind.PROFILES,MASTER,profileBackup,oldPassword);
        assertArrayEquals(damaged,Files.readAllBytes(passkeyFile.toPath()));
        assertThrows(IOException.class,()->shared.unlock(MASTER));
        shared.restore(SharedVault.BackupKind.PASSKEYS,MASTER,passkeyBackup,oldPassword);
        shared.unlock(MASTER); assertArrayEquals(secret,VaultSession.profiles().get(0).getSecret());
        Arrays.fill(secret,(byte)0);
    }

    @Test public void recoveryRejectsBadPasswordsBackupsAndStorageFailureWithoutChangingEitherStore() throws Exception {
        File directory=temporary.newFolder(); PasskeyVault passkeys=new PasskeyVault(directory); Profiles profiles=new Profiles();
        shared=new SharedVault(new MasterPasswordStore(directory),passkeys,profiles); shared.setup(MASTER,null,null);
        byte[] profileBackup=shared.exportProfiles(), passkeyBackup=passkeys.exportBackup(MASTER);
        shared.invalidate(); shared.lock();
        File passkeyFile=new File(directory,"passkeys.vault");
        byte[] originalPasskeys=Files.readAllBytes(passkeyFile.toPath()), originalProfiles=profiles.bytes.clone();
        char[] wrong="incorrect password".toCharArray();
        for(SharedVault.BackupKind kind:SharedVault.BackupKind.values()) {
            byte[] backup=kind==SharedVault.BackupKind.PASSKEYS?passkeyBackup:profileBackup;
            assertThrows(IOException.class,()->shared.restore(kind,wrong,backup,MASTER));
            assertThrows(IOException.class,()->shared.restore(kind,MASTER,backup,wrong));
            byte[] modified=backup.clone(); modified[modified.length-1]^=1;
            assertThrows(IOException.class,()->shared.restore(kind,MASTER,modified,MASTER));
            assertThrows(IOException.class,()->shared.restore(kind,MASTER,new byte[4],MASTER));
            int[] checks={0};
            assertThrows(IOException.class,()->shared.restore(kind,MASTER,backup,MASTER,()->{
                if(++checks[0]==2) throw new IOException("Recovery cancelled before commit");
            }));
            assertEquals(2,checks[0]);
            assertFalse(shared.isUnlocked()); assertFalse(passkeys.isUnlocked()); assertFalse(VaultSession.isUnlocked());
            assertArrayEquals(originalProfiles,profiles.bytes); assertArrayEquals(originalPasskeys,Files.readAllBytes(passkeyFile.toPath()));
        }
        profiles.failSave=true;
        assertThrows(IOException.class,()->shared.restore(SharedVault.BackupKind.PROFILES,MASTER,profileBackup,MASTER));
        assertArrayEquals(originalProfiles,profiles.bytes); assertArrayEquals(originalPasskeys,Files.readAllBytes(passkeyFile.toPath()));
    }

    @Test public void sixCharacterMasterUnlocksAndExportsBothPortableBackupFormats() throws Exception {
        File directory=temporary.newFolder(); PasskeyVault passkeys=new PasskeyVault(directory); Profiles profiles=new Profiles();
        shared=new SharedVault(new MasterPasswordStore(directory),passkeys,profiles);
        assertThrows(IOException.class,()->shared.setup("12345".toCharArray(),null,null));
        assertFalse(shared.exists()); assertFalse(profiles.exists()); assertFalse(passkeys.exists());
        char[] six="six!23".toCharArray(); shared.setup(six,null,null);
        byte[] profileBackup=shared.exportProfiles(), passkeyBackup=passkeys.exportBackup(six);
        assertTrue(BackupCodec.decrypt(profileBackup,six).isEmpty());
        PasskeyVault destination=new PasskeyVault(temporary.newFolder()); destination.enroll(six);
        assertEquals(0,destination.importBackup(passkeyBackup,six)); destination.lock();
        shared.invalidate(); shared.lock(); shared.unlock(six);
        assertTrue(shared.isUnlocked()); assertTrue(passkeys.isUnlocked()); assertTrue(VaultSession.isUnlocked());
    }

    @Test public void passwordChangePreservesDataClosesSessionAndUsesNewPasswordForExports() throws Exception {
        File directory=temporary.newFolder(); PasskeyVault passkeys=new PasskeyVault(directory); Profiles profiles=new Profiles();
        MasterPasswordStore master=new MasterPasswordStore(directory,(source,target)->Files.move(source.toPath(),target.toPath(),
                StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING));
        HmacProfile profile=HmacProfile.generate("Personal key",2,true); byte[] secret=profile.getSecret();
        profiles.bytes=BackupCodec.encrypt(Collections.singletonList(profile),MASTER); profile.destroy();
        shared=new SharedVault(master,passkeys,profiles); shared.setup(MASTER,null,MASTER);
        byte[] oldBackup=shared.exportProfiles(), oldPasskeyBackup=passkeys.exportBackup(MASTER);
        byte[] beforeProfiles=profiles.bytes.clone(); File file=new File(directory,"passkeys.vault");
        byte[] beforePasskeys=Files.readAllBytes(file.toPath()); char[] next="new!23".toCharArray();
        shared.changePassword(MASTER,next,()->{});
        assertFalse(shared.isUnlocked()); assertFalse(VaultSession.isUnlocked()); assertFalse(passkeys.isUnlocked());
        assertThrows(IOException.class,shared::password);
        assertArrayEquals(beforeProfiles,profiles.bytes); assertArrayEquals(beforePasskeys,Files.readAllBytes(file.toPath()));
        assertThrows(IOException.class,()->shared.unlock(MASTER)); shared.unlock(next);
        assertArrayEquals(next,shared.password()); assertArrayEquals(secret,VaultSession.profiles().get(0).getSecret());
        List<HmacProfile> old=BackupCodec.decrypt(oldBackup,MASTER), updated=BackupCodec.decrypt(shared.exportProfiles(),next);
        try { assertArrayEquals(secret,old.get(0).getSecret()); assertArrayEquals(secret,updated.get(0).getSecret()); }
        finally { for(HmacProfile value:old)value.destroy(); for(HmacProfile value:updated)value.destroy(); }
        assertEquals(0,passkeys.importBackup(oldPasskeyBackup,MASTER));
        PasskeyVault restored=new PasskeyVault(temporary.newFolder()); restored.enroll(next);
        assertEquals(0,restored.importBackup(passkeys.exportBackup(next),next)); restored.lock();
        shared.invalidate(); shared.lock();
        shared=new SharedVault(master,new PasskeyVault(directory),profiles); shared.unlock(next);
        assertTrue(shared.isUnlocked()); Arrays.fill(secret,(byte)0);
    }

    @Test public void storesOpenConcurrentlyAndCancellationDrainsSecretsBeforeReturning() throws Exception {
        char[] legacy="legacy vault password".toCharArray();
        MasterPasswordStore master=mock(MasterPasswordStore.class); PasskeyVault passkeys=mock(PasskeyVault.class);
        MasterPasswordStore.Passwords wrapped=new MasterPasswordStore.Passwords(legacy.clone(),legacy.clone());
        when(master.open(eq(MASTER),any(VaultKeyCache.class))).thenReturn(wrapped); when(passkeys.exists()).thenReturn(true);
        byte[] backup=BackupCodec.encrypt(Collections.emptyList(),legacy);
        CountDownLatch reading=new CountDownLatch(1), overlapping=new CountDownLatch(1), release=new CountDownLatch(1);
        SharedVault.ProfileStore profiles=new SharedVault.ProfileStore() {
            public boolean exists() { return true; }
            public byte[] readEncrypted() throws IOException {
                reading.countDown();
                try { if(!release.await(10,TimeUnit.SECONDS)) throw new IOException("Timed out"); }
                catch(InterruptedException error) { Thread.currentThread().interrupt(); throw new IOException(error); }
                return backup.clone();
            }
            public void saveEncrypted(byte[] bytes) { fail("Unlock must not rewrite existing profiles"); }
        };
        doAnswer(invocation->{
            if(!reading.await(5,TimeUnit.SECONDS)) throw new IOException("Store opening was serialized");
            overlapping.countDown(); return null;
        }).when(passkeys).unlock(any(char[].class),any(VaultKeyCache.class));
        shared=new SharedVault(master,passkeys,profiles); ExecutorService worker=Executors.newSingleThreadExecutor();
        try {
            Future<?> result=worker.submit(()->{ shared.unlock(MASTER); return null; });
            assertTrue(overlapping.await(5,TimeUnit.SECONDS)); shared.invalidate();
            assertFalse(result.isDone()); release.countDown();
            ExecutionException failure=assertThrows(ExecutionException.class,()->result.get(10,TimeUnit.SECONDS));
            assertTrue(failure.getCause() instanceof IOException);
            assertFalse(shared.isUnlocked()); assertFalse(VaultSession.isUnlocked());
            assertArrayEquals(new char[legacy.length],wrapped.passkeys); assertArrayEquals(new char[legacy.length],wrapped.profiles);
        } finally { release.countDown(); worker.shutdown(); assertTrue(worker.awaitTermination(15,TimeUnit.SECONDS)); }
    }
}
