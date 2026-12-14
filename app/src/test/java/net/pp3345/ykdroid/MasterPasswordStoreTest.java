package net.pp3345.ykdroid;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import static org.junit.Assert.*;

public class MasterPasswordStoreTest {
    @Rule public TemporaryFolder temporary=new TemporaryFolder();
    @Test public void wrapsUnicodePasswordsWithoutPlaintextAndClearsDecodedCopies() throws Exception {
        File directory=temporary.newFolder(); MasterPasswordStore store=new MasterPasswordStore(directory);
        char[] master="a shared master password".toCharArray(), p="passkeys-é-東京-🔑".toCharArray(), h="profiles-東京-🔐".toCharArray();
        store.create(master,p,h);
        byte[] disk=Files.readAllBytes(new File(directory,"master.vault").toPath());
        assertFalse(new String(disk,StandardCharsets.UTF_8).contains(new String(p)));
        assertFalse(new String(disk,StandardCharsets.UTF_8).contains(new String(h)));
        MasterPasswordStore.Passwords decoded=store.open(master);
        assertArrayEquals(p,decoded.passkeys); assertArrayEquals(h,decoded.profiles);
        decoded.close(); assertArrayEquals(new char[p.length],decoded.passkeys); assertArrayEquals(new char[h.length],decoded.profiles);
        assertThrows(IOException.class,()->store.create(master,p,h));
    }
    @Test public void rejectsWrongMasterAndModifiedHeaderOrCiphertext() throws Exception {
        File directory=temporary.newFolder(); MasterPasswordStore store=new MasterPasswordStore(directory);
        char[] password="master password for testing".toCharArray();
        store.create(password,"legacy passkeys".toCharArray(),"legacy profiles".toCharArray());
        File file=new File(directory,"master.vault"); byte[] original=Files.readAllBytes(file.toPath());
        assertThrows(IOException.class,()->store.open("wrong master password".toCharArray()));
        for(int offset:new int[]{0,11,15,47,original.length-1}) {
            byte[] modified=original.clone(); modified[offset]^=1; Files.write(file.toPath(),modified);
            assertThrows(IOException.class,()->store.open(password));
        }
        Files.write(file.toPath(),Arrays.copyOf(original,original.length-1));
        assertThrows(IOException.class,()->store.open(password));
    }
    @Test public void cancellationBeforeCommitLeavesNoSharedVaultOrPendingFile() throws Exception {
        File directory=temporary.newFolder(); MasterPasswordStore store=new MasterPasswordStore(directory);
        int[] checks={0};
        assertThrows(IOException.class,()->store.create("chosen master password".toCharArray(),"passkeys".toCharArray(),"profiles".toCharArray(),()->{
            if(++checks[0]==2) throw new IOException("Cancelled");
        }));
        assertFalse(store.exists()); assertFalse(new File(directory,"master.vault.new").exists());
    }

    private static MasterPasswordStore atomicStore(File directory) {
        // Windows File.renameTo does not replace existing files; use the equivalent atomic
        // replacement here. The production default uses Android's POSIX rename.
        return new MasterPasswordStore(directory,(source,target)->Files.move(source.toPath(),target.toPath(),
                StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING));
    }
    @Test public void changingPasswordPreservesWrappedSecretsAndRevokesOldMaster() throws Exception {
        File directory=temporary.newFolder(); MasterPasswordStore store=atomicStore(directory);
        char[] old="previous master password".toCharArray(), next="new!23".toCharArray();
        char[] p="passkey store password".toCharArray(), h="profile store password".toCharArray();
        store.create(old,p,h); File file=new File(directory,"master.vault");
        byte[] before=Files.readAllBytes(file.toPath());
        Files.write(new File(directory,"master.vault.bak").toPath(),before);
        store.changePassword(old,next,()->{});
        assertFalse(Arrays.equals(before,Files.readAllBytes(file.toPath())));
        assertThrows(IOException.class,()->store.open(old));
        try(MasterPasswordStore.Passwords wrapped=atomicStore(directory).open(next)) {
            assertArrayEquals(p,wrapped.passkeys); assertArrayEquals(h,wrapped.profiles);
        }
        assertFalse(new File(directory,"master.vault.bak").exists());
        assertFalse(new File(directory,"master.vault.new").exists());
    }
    @Test public void badCurrentPasswordCancellationAndFailedReplacementKeepOldMasterUsable() throws Exception {
        File directory=temporary.newFolder(); MasterPasswordStore store=atomicStore(directory);
        char[] old="previous master password".toCharArray(), next="new!23".toCharArray();
        store.create(old,"passkey password".toCharArray(),"profile password".toCharArray());
        File file=new File(directory,"master.vault"); byte[] before=Files.readAllBytes(file.toPath());
        assertThrows(IOException.class,()->store.changePassword("wrong password".toCharArray(),next,()->{}));
        assertThrows(IOException.class,()->store.changePassword(old,"short".toCharArray(),()->{}));
        int[] checks={0};
        assertThrows(IOException.class,()->store.changePassword(old,next,()->{
            if(++checks[0]==3) throw new IOException("Cancelled before commit");
        }));
        assertEquals(3,checks[0]);
        MasterPasswordStore failing=new MasterPasswordStore(directory,(source,target)->{throw new IOException("Simulated rename failure");});
        assertThrows(IOException.class,()->failing.changePassword(old,next,()->{}));
        assertArrayEquals(before,Files.readAllBytes(file.toPath()));
        assertFalse(new File(directory,"master.vault.new").exists());
        try(MasterPasswordStore.Passwords wrapped=store.open(old)) { assertTrue(wrapped.passkeys.length>0); }
        assertThrows(IOException.class,()->store.open(next));
    }
    @Test public void changeAlsoHandlesTheFallbackMasterFileWithoutRetainingOldPassword() throws Exception {
        File directory=temporary.newFolder(); MasterPasswordStore store=atomicStore(directory);
        char[] old="previous master password".toCharArray(), next="new!23".toCharArray();
        store.create(old,"passkey password".toCharArray(),"profile password".toCharArray());
        assertTrue(new File(directory,"master.vault").renameTo(new File(directory,"master.vault.bak")));
        store.changePassword(old,next,()->{});
        try(MasterPasswordStore.Passwords wrapped=store.open(next)) { assertTrue(wrapped.passkeys.length>0); }
        assertThrows(IOException.class,()->store.open(old));
    }
}
