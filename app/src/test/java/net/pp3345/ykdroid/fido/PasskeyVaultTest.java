package net.pp3345.ykdroid.fido;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.security.Signature;
import java.util.Arrays;
import java.util.Map;
import static org.junit.Assert.*;

public class PasskeyVaultTest {
    @Rule public TemporaryFolder temporary = new TemporaryFolder();
    private static final char[] PASSWORD="portable vault password".toCharArray();

    @Test public void encryptedDiskAndPortableBackupPreserveIdsAndPrivateKeyAcrossDifferentVaults() throws Exception {
        File sourceDirectory=temporary.newFolder();PasskeyVault source=new PasskeyVault(sourceDirectory);source.enroll(PASSWORD);
        PasskeyCredential original=PasskeyCredential.create("example.com","alice","Alice",new byte[]{1,2},true);source.add(original);
        byte[] id=original.getCredentialId();Map<Object,Object> publicKey=original.cosePublicKey();
        long createdAt=original.getCreatedAt();
        byte[] disk=Files.readAllBytes(new File(sourceDirectory,"passkeys.vault").toPath());
        assertFalse(contains(disk,"example.com".getBytes("UTF-8")));assertFalse(contains(disk,id));
        byte[] backup=source.exportBackup(PASSWORD);assertFalse(original.isBackedUp());
        source.recordUse(original); long lastUsedAt=original.getLastUsedAt(); assertTrue(lastUsedAt>0);
        assertEquals(0,source.importBackup(backup,PASSWORD));
        assertEquals(lastUsedAt,source.listCredentials().get(0).getLastUsedAt());
        assertTrue(source.listCredentials().get(0).isBackedUp());
        source.markBackupExported();assertTrue(source.listCredentials().get(0).isBackedUp());
        source.lock();assertThrows(IOException.class,source::listCredentials);
        assertThrows(java.security.GeneralSecurityException.class,()->original.sign(new byte[]{1}));
        source.unlock(PASSWORD);assertArrayEquals(id,source.listCredentials().get(0).getCredentialId());
        assertEquals(createdAt,source.listCredentials().get(0).getCreatedAt());
        assertEquals(lastUsedAt,source.listCredentials().get(0).getLastUsedAt());
        PasskeyVault destination=new PasskeyVault(temporary.newFolder());destination.enroll("different local password".toCharArray());
        assertEquals(1,destination.importBackup(backup,PASSWORD));assertEquals(0,destination.importBackup(backup,PASSWORD));
        PasskeyCredential restored=destination.listCredentials().get(0);assertArrayEquals(id,restored.getCredentialId());assertTrue(restored.isBackedUp());
        assertEquals(createdAt,restored.getCreatedAt()); assertEquals(0,restored.getLastUsedAt());
        Signature verify=Signature.getInstance("SHA256withECDSA");verify.initVerify(CtapAuthenticatorTest.publicKey((byte[])publicKey.get(-2L),(byte[])publicKey.get(-3L)));
        verify.update(new byte[]{1,2,3});assertTrue(verify.verify(restored.sign(new byte[]{1,2,3})));
        source.lock();destination.lock();
    }

    @Test public void incorrectPasswordTamperingAndEnvelopeCorruptionNeverUnlockOrImport() throws Exception {
        File directory=temporary.newFolder();PasskeyVault vault=new PasskeyVault(directory);vault.enroll(PASSWORD);
        byte[] backup=vault.exportBackup(PASSWORD);
        assertThrows(IOException.class,()->vault.importBackup(backup,"wrong password".toCharArray()));assertTrue(vault.listCredentials().isEmpty());
        byte[] tampered=backup.clone();tampered[tampered.length-1]^=1;
        assertThrows(IOException.class,()->vault.importBackup(tampered,PASSWORD));assertTrue(vault.listCredentials().isEmpty());
        byte[] changedHeader=backup.clone();changedHeader[12]^=1;
        assertThrows(IOException.class,()->vault.importBackup(changedHeader,PASSWORD));
        assertThrows(IOException.class,()->vault.importBackup(Arrays.copyOf(backup,backup.length-1),PASSWORD));
        vault.lock();assertThrows(IOException.class,()->vault.unlock("wrong password".toCharArray()));assertFalse(vault.isUnlocked());
        vault.unlock(PASSWORD);assertTrue(vault.isUnlocked());vault.lock();
    }

    @Test public void failedAtomicWriteKeepsExistingCredentialsAndDiskRecoverable() throws Exception {
        File directory=temporary.newFolder();PasskeyVault vault=new PasskeyVault(directory);vault.enroll(PASSWORD);
        File obstruction=new File(directory,"passkeys.vault.new");assertTrue(obstruction.mkdir());
        PasskeyCredential candidate=PasskeyCredential.create("example.com","alice","Alice",new byte[]{1},true);
        assertThrows(IOException.class,()->vault.add(candidate));assertTrue(vault.listCredentials().isEmpty());
        candidate.destroy();vault.lock();vault.unlock(PASSWORD);assertTrue(vault.listCredentials().isEmpty());vault.lock();
    }

    @Test public void startupRecoversEncryptedBackupAfterInterruptedRenameAndLocksByDefault() throws Exception {
        File directory=temporary.newFolder();PasskeyVault vault=new PasskeyVault(directory);vault.enroll(PASSWORD);vault.lock();
        assertTrue(new File(directory,"passkeys.vault").renameTo(new File(directory,"passkeys.vault.bak")));
        PasskeyVault restarted=new PasskeyVault(directory);assertTrue(restarted.exists());assertFalse(restarted.isUnlocked());
        restarted.unlock(PASSWORD);assertTrue(restarted.listCredentials().isEmpty());restarted.lock();
        assertThrows(IOException.class,()->new PasskeyVault(temporary.newFolder()).enroll("short".toCharArray()));
    }

    @Test public void recoveryPreservesCredentialKeysAndChecksCancellationBeforeCommit() throws Exception {
        File directory=temporary.newFolder(); PasskeyVault vault=new PasskeyVault(directory); vault.enroll(PASSWORD);
        PasskeyCredential credential=PasskeyCredential.create("example.com","alice","Alice",new byte[]{1},true); vault.add(credential);
        byte[] id=credential.getCredentialId(); Map<Object,Object> publicKey=credential.cosePublicKey();
        byte[] backup=vault.exportBackup(PASSWORD); vault.lock();
        File file=new File(directory,"passkeys.vault"); byte[] damaged={1,2,3}; Files.write(file.toPath(),damaged);
        char[] local="different local password".toCharArray();
        assertThrows(IOException.class,()->vault.restoreBackup(backup,PASSWORD,local,()->{throw new IOException("Cancelled");}));
        assertArrayEquals(damaged,Files.readAllBytes(file.toPath())); assertFalse(vault.isUnlocked());
        assertFalse(new File(directory,"passkeys.vault.new").exists());
        File obstruction=new File(directory,"passkeys.vault.new"); assertTrue(obstruction.mkdir());
        assertThrows(IOException.class,()->vault.restoreBackup(backup,PASSWORD,local,()->{}));
        assertArrayEquals(damaged,Files.readAllBytes(file.toPath()));
        vault.restoreBackup(backup,PASSWORD,local,()->{}); assertFalse(vault.isUnlocked());
        vault.unlock(local); PasskeyCredential restored=vault.listCredentials().get(0); assertArrayEquals(id,restored.getCredentialId());
        Signature verifier=Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(CtapAuthenticatorTest.publicKey((byte[])publicKey.get(-2L),(byte[])publicKey.get(-3L)));
        verifier.update(new byte[]{7,8,9}); assertTrue(verifier.verify(restored.sign(new byte[]{7,8,9}))); vault.lock();
    }

    @Test public void deletionTargetsOneDuplicateAndPersistsWithoutDamagingTheOtherKey() throws Exception {
        File directory=temporary.newFolder(); PasskeyVault vault=new PasskeyVault(directory); vault.enroll(PASSWORD);
        PasskeyCredential first=PasskeyCredential.create("example.com","alice","Alice",new byte[]{1},true);
        PasskeyCredential second=PasskeyCredential.create("example.com","alice","Alice",new byte[]{2},true);
        vault.add(first); vault.add(second);
        byte[] firstId=first.getCredentialId(), secondId=second.getCredentialId();
        assertTrue(vault.delete(firstId,()->{}));
        assertFalse(vault.delete(firstId,()->{}));
        assertThrows(java.security.GeneralSecurityException.class,()->first.sign(new byte[]{1}));
        assertNotNull(second.sign(new byte[]{1}));
        assertEquals(1,vault.listCredentials().size());
        vault.lock(); assertThrows(IOException.class,()->vault.delete(secondId,()->{}));
        vault.unlock(PASSWORD);
        assertEquals(1,vault.listCredentials().size());
        assertArrayEquals(secondId,vault.listCredentials().get(0).getCredentialId());
        assertTrue(vault.find("example.com",java.util.Collections.singletonList(firstId)).isEmpty());
        assertTrue(vault.delete(secondId,()->{}));
        vault.lock(); vault.unlock(PASSWORD); assertTrue(vault.listCredentials().isEmpty()); vault.lock();
    }

    @Test public void usageHistorySurvivesExportAndFailedWritesDoNotChangeIt() throws Exception {
        File directory=temporary.newFolder(); PasskeyVault vault=new PasskeyVault(directory); vault.enroll(PASSWORD);
        PasskeyCredential key=PasskeyCredential.create("example.com","alice","Alice",new byte[]{1},true); vault.add(key);
        File obstruction=new File(directory,"passkeys.vault.new"); assertTrue(obstruction.mkdir());
        assertThrows(IOException.class,()->vault.recordUse(key)); assertEquals(0,key.getLastUsedAt());
        vault.recordUse(key); long used=key.getLastUsedAt(); assertTrue(used>0);
        byte[] backup=vault.exportBackup(PASSWORD);
        PasskeyVault restored=new PasskeyVault(temporary.newFolder()); restored.enroll(PASSWORD);
        restored.importBackup(backup,PASSWORD);
        assertEquals(used,restored.listCredentials().get(0).getLastUsedAt());
        assertEquals(key.getCreatedAt(),restored.listCredentials().get(0).getCreatedAt());
        restored.lock(); vault.lock();
    }

    @Test public void failedOrCancelledDeletionPreservesBothDiskAndSigningKey() throws Exception {
        File directory=temporary.newFolder(); PasskeyVault vault=new PasskeyVault(directory); vault.enroll(PASSWORD);
        PasskeyCredential key=PasskeyCredential.create("example.com","alice","Alice",new byte[]{1},true); vault.add(key);
        File file=new File(directory,"passkeys.vault"); byte[] original=Files.readAllBytes(file.toPath());
        assertThrows(IOException.class,()->vault.delete(key.getCredentialId(),()->{throw new IOException("Session expired");}));
        assertArrayEquals(original,Files.readAllBytes(file.toPath()));
        File obstruction=new File(directory,"passkeys.vault.new"); assertTrue(obstruction.mkdir());
        assertThrows(IOException.class,()->vault.delete(key.getCredentialId(),()->{}));
        assertArrayEquals(original,Files.readAllBytes(file.toPath()));
        assertEquals(1,vault.listCredentials().size()); assertNotNull(key.sign(new byte[]{1}));
        vault.lock(); vault.unlock(PASSWORD); assertEquals(1,vault.listCredentials().size()); vault.lock();
    }

    private static boolean contains(byte[] bytes,byte[] needle) {
        for(int i=0;i<=bytes.length-needle.length;i++){boolean match=true;for(int j=0;j<needle.length;j++)if(bytes[i+j]!=needle[j]){match=false;break;}if(match)return true;}
        return false;
    }
}
