package net.pp3345.ykdroid;

import java.io.IOException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import net.pp3345.ykdroid.backup.BackupCodec;
import net.pp3345.ykdroid.backup.HmacProfile;
import net.pp3345.ykdroid.fido.PasskeyVault;

/** One authenticated session for both credential types, with failure-closed migration. */
final class SharedVault {
    enum BackupKind { PASSKEYS, PROFILES }
    interface ProfileStore {
        boolean exists();
        byte[] readEncrypted() throws IOException;
        void saveEncrypted(byte[] bytes) throws IOException;
    }
    private final MasterPasswordStore master;
    private final PasskeyVault passkeys;
    private final ProfileStore profiles;
    private final AtomicLong epoch=new AtomicLong();
    private volatile boolean unlocked;
    private char[] password;
    private VaultKeyCache sessionKeys;
    SharedVault(MasterPasswordStore master,PasskeyVault passkeys,ProfileStore profiles) {
        this.master=master; this.passkeys=passkeys; this.profiles=profiles;
    }
    boolean exists() { return master.exists(); }
    boolean isUnlocked() { return unlocked; }
    void invalidate() { epoch.incrementAndGet(); unlocked=false; }
    synchronized char[] password() throws IOException {
        if(!unlocked || password==null) throw new IOException("Unlock your vault first.");
        return password.clone();
    }
    synchronized void lock() { unlocked=false; erase(); }
    private void erase() {
        if(password!=null) Arrays.fill(password,'\0'); password=null;
        if(sessionKeys!=null) sessionKeys.close(); sessionKeys=null;
        passkeys.lock(); VaultSession.lock();
    }
    synchronized void setup(char[] chosen,char[] previousPasskeys,char[] previousProfiles) throws IOException {
        long request=epoch.get();
        if(master.exists()) throw new IOException("Unlock the existing shared vault.");
        unlocked=false; erase();
        char[] p=null,h=null;
        try {
            p=passkeys.exists()?copyPassword(previousPasskeys):randomPassword();
            h=profiles.exists()?copyPassword(previousProfiles):randomPassword();
            // Authenticate both legacy stores before creating any new file.
            if(passkeys.exists()) { passkeys.unlock(p); passkeys.lock(); }
            if(profiles.exists()) {
                List<HmacProfile> verified=BackupCodec.decrypt(profiles.readEncrypted(),h);
                destroy(verified);
            }
            check(request); master.create(chosen,p,h,()->check(request));
            try(VaultKeyCache keys=new VaultKeyCache()) { open(chosen,p,h,request,keys); }
        } finally { if(p!=null) Arrays.fill(p,'\0'); if(h!=null) Arrays.fill(h,'\0'); if(!unlocked) erase(); }
    }
    synchronized void unlock(char[] entered) throws IOException {
        long request=epoch.get();
        unlocked=false; erase();
        try(VaultKeyCache keys=new VaultKeyCache(); MasterPasswordStore.Passwords wrapped=master.open(entered,keys)) {
            open(entered,wrapped.passkeys,wrapped.profiles,request,keys);
        }
    }
    synchronized void unlockWithDevice(DeviceUnlockData data) throws IOException {
        long request=epoch.get(); unlocked=false; erase();
        if(!java.security.MessageDigest.isEqual(master.fingerprint(),data.binding))
            throw new IOException("The master password changed. Enable phone unlock again.");
        try(MasterPasswordStore.Passwords wrapped=master.open(data.password,data.keys)) {
            check(request); open(data.password,wrapped.passkeys,wrapped.profiles,request,data.keys);
        } finally { if(!unlocked) erase(); }
    }
    synchronized DeviceUnlockData deviceUnlockData() throws IOException {
        if(!unlocked || password==null || sessionKeys==null) throw new IOException("Unlock your vault first.");
        long request=epoch.get();
        // Also refresh newly created/restored stores. AEAD authentication is never skipped.
        try(MasterPasswordStore.Passwords wrapped=master.open(password,sessionKeys)) {
            passkeys.unlock(wrapped.passkeys,sessionKeys);
            List<HmacProfile> verified=BackupCodec.decrypt(profiles.readEncrypted(),wrapped.profiles,sessionKeys);
            destroy(verified); check(request);
            return new DeviceUnlockData(password.clone(),master.fingerprint(),sessionKeys.copy());
        } catch(IOException | RuntimeException error) { unlocked=false; erase(); throw error; }
    }
    /** Rewraps the stores' passwords and closes the session; credential files are unchanged. */
    synchronized void changePassword(char[] current,char[] next,MasterPasswordStore.CommitCheck authorized) throws IOException {
        long request=epoch.get(); unlocked=false; erase();
        try {
            master.changePassword(current,next,()->{ check(request); authorized.check(); });
        } finally { erase(); }
    }

    /** Repairs one store without needing to open either store. Always leaves the session locked. */
    synchronized void restore(BackupKind kind, char[] entered, byte[] backup, char[] backupPassword) throws IOException {
        restore(kind,entered,backup,backupPassword,()->{ });
    }
    synchronized void restore(BackupKind kind, char[] entered, byte[] backup, char[] backupPassword,
                              PasskeyVault.CommitCheck authorized) throws IOException {
        long request=epoch.get();
        unlocked=false; erase();
        try(MasterPasswordStore.Passwords wrapped=master.open(entered)) {
            check(request); authorized.check();
            if(kind==BackupKind.PASSKEYS) {
                passkeys.restoreBackup(backup,backupPassword,wrapped.passkeys,()->{ check(request); authorized.check(); });
            } else if(kind==BackupKind.PROFILES) {
                List<HmacProfile> restored=BackupCodec.decrypt(backup,backupPassword);
                byte[] encrypted=null;
                try {
                    encrypted=BackupCodec.encrypt(restored,wrapped.profiles);
                    check(request); authorized.check(); profiles.saveEncrypted(encrypted);
                } finally { destroy(restored); if(encrypted!=null) Arrays.fill(encrypted,(byte)0); }
            } else throw new IOException("Select the backup type.");
        } finally { erase(); }
    }
    private void open(char[] entered,char[] p,char[] h,long request,VaultKeyCache keys) throws IOException {
        ProfileData data=null;
        boolean transferred=false;
        // The stores have independent salts and keys. Derive both after master authentication,
        // without making the user wait for one store's PBKDF2 before starting the other.
        FutureTask<ProfileData> loading=new FutureTask<>(()->prepareProfiles(h,request,keys));
        Thread profileWorker=new Thread(loading,"vault-profile-unlock");
        profileWorker.start();
        try {
            check(request);
            if(passkeys.exists()) passkeys.unlock(p,keys); else passkeys.enroll(p);
            data=awaitProfiles(loading);
            check(request);
            if(data.newFile!=null) profiles.saveEncrypted(data.newFile);
            check(request);
            VaultSession.unlock(data.entries,h); transferred=true;
            password=entered.clone(); sessionKeys=keys.copy(); unlocked=true;
            // An expiry racing the final commit must not revive this session.
            check(request);
        } catch(IOException | RuntimeException error) { unlocked=false; erase(); throw error; }
        finally {
            // Never cancel and discard a Future holding decrypted secrets. Drain it even if
            // passkey unlock failed or the caller was interrupted, then wipe its owned data.
            if(data==null) try { data=awaitProfiles(loading); } catch(IOException ignored) { }
            if(data!=null) {
                if(!transferred) destroy(data.entries);
                if(data.newFile!=null) Arrays.fill(data.newFile,(byte)0);
            }
        }
    }
    private static final class ProfileData {
        final List<HmacProfile> entries;
        final byte[] newFile;
        ProfileData(List<HmacProfile> entries,byte[] newFile) { this.entries=entries; this.newFile=newFile; }
    }
    private ProfileData prepareProfiles(char[] h,long request,VaultKeyCache keys) throws IOException {
        check(request);
        if(profiles.exists()) return new ProfileData(BackupCodec.decrypt(profiles.readEncrypted(),h,keys),null);
        List<HmacProfile> empty=Collections.emptyList();
        return new ProfileData(empty,BackupCodec.encrypt(empty,h));
    }
    private static ProfileData awaitProfiles(FutureTask<ProfileData> loading) throws IOException {
        boolean interrupted=false;
        try {
            for(;;) {
                try { return loading.get(); }
                catch(InterruptedException error) { interrupted=true; }
                catch(ExecutionException error) { throw new IOException("Could not open key profiles.",error.getCause()); }
            }
        } finally { if(interrupted) Thread.currentThread().interrupt(); }
    }
    private void check(long expected) throws IOException {
        if(expected!=epoch.get() || Thread.currentThread().isInterrupted()) throw new IOException("The vault session expired.");
    }
    synchronized byte[] exportProfiles() throws IOException {
        if(!unlocked || password==null) throw new IOException("Unlock your vault first.");
        long request=epoch.get(); List<HmacProfile> snapshot=VaultSession.copyProfiles(); byte[] result=null;
        try {
            result=BackupCodec.encrypt(snapshot,password); check(request);
            byte[] transferred=result; result=null; return transferred;
        } finally { destroy(snapshot); if(result!=null) Arrays.fill(result,(byte)0); }
    }
    private static char[] copyPassword(char[] value) throws IOException {
        if(value==null || value.length==0 || value.length>1024) throw new IOException("Enter the existing vault password.");
        return value.clone();
    }
    private static char[] randomPassword() {
        char[] value=new char[48]; SecureRandom random=new SecureRandom();
        String alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        for(int i=0;i<value.length;i++) value[i]=alphabet.charAt(random.nextInt(alphabet.length()));
        return value;
    }
    private static void destroy(List<HmacProfile> values) { if(values!=null) for(HmacProfile value:values) value.destroy(); }
}
