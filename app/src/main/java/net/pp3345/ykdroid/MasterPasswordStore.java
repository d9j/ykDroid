package net.pp3345.ykdroid;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

/** The master password wraps the existing stores' passwords; no legacy file is rewritten. */
final class MasterPasswordStore {
    private static final byte[] MAGIC = "YKDMASTR".getBytes(StandardCharsets.US_ASCII);
    private static final int HEADER = 48, ITERATIONS = 1400000, MAX_SIZE = 16384;
    private final File file, previous, pending;
    interface AtomicReplace { void replace(File source,File target) throws IOException; }
    private final AtomicReplace replacement;
    MasterPasswordStore(File directory) {
        // Android's same-directory rename replaces the target atomically, without retaining
        // a second wrapper that could still be opened with the old master password.
        this(directory,(source,target)->{
            if(!source.renameTo(target)) throw new IOException("Could not commit the master password.");
        });
    }
    MasterPasswordStore(File directory,AtomicReplace replacement) {
        file = new File(directory,"master.vault");
        previous = new File(directory,"master.vault.bak");
        pending = new File(directory,"master.vault.new");
        this.replacement=replacement;
    }
    boolean exists() { return file.exists() || previous.exists(); }
    interface CommitCheck { void check() throws IOException; }
    static final class Passwords implements AutoCloseable {
        final char[] passkeys, profiles;
        Passwords(char[] passkeys, char[] profiles) { this.passkeys=passkeys; this.profiles=profiles; }
        @Override public void close() { Arrays.fill(passkeys,'\0'); Arrays.fill(profiles,'\0'); }
    }
    void create(char[] master, char[] passkeys, char[] profiles) throws IOException {
        create(master,passkeys,profiles,()->{ });
    }
    void create(char[] master, char[] passkeys, char[] profiles, CommitCheck commit) throws IOException {
        if (exists()) throw new IOException("A shared vault already exists.");
        write(master,passkeys,profiles,commit,false);
    }
    void changePassword(char[] current,char[] next,CommitCheck commit) throws IOException {
        validate(next,true); commit.check();
        try(Passwords wrapped=open(current)) {
            write(next,wrapped.passkeys,wrapped.profiles,commit,true);
        }
    }
    private void write(char[] master,char[] passkeys,char[] profiles,CommitCheck commit,boolean changing) throws IOException {
        validate(master,true); validate(passkeys,false); validate(profiles,false);
        byte[] salt=new byte[16], nonce=new byte[12]; SecureRandom random=new SecureRandom();
        random.nextBytes(salt); random.nextBytes(nonce);
        byte[] key=null, plaintext=null, ciphertext=null, first=null, second=null;
        try {
            commit.check();
            first=utf8(passkeys); second=utf8(profiles);
            plaintext=ByteBuffer.allocate(12+first.length+second.length)
                .putInt(1).putInt(first.length).put(first).putInt(second.length).put(second).array();
            byte[] header=ByteBuffer.allocate(HEADER).put(MAGIC).putInt(1).putInt(ITERATIONS)
                .put(salt).put(nonce).putInt(plaintext.length+16).array();
            key=derive(master,salt);
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE,new SecretKeySpec(key,"AES"),new GCMParameterSpec(128,nonce));
            cipher.updateAAD(header); ciphertext=cipher.doFinal(plaintext);
            File directory=file.getParentFile();
            if(!directory.isDirectory() && !directory.mkdirs()) throw new IOException("Vault storage is unavailable.");
            try(FileOutputStream output=new FileOutputStream(pending)) {
                output.write(header); output.write(ciphertext); output.flush(); output.getFD().sync();
            }
            commit.check();
            if(changing) {
                File target=file.exists()?file:previous;
                if(!target.isFile()) throw new IOException("The shared vault is unavailable.");
                if(file.exists() && previous.exists() && !previous.delete()) throw new IOException("Could not remove the previous master wrapper.");
                replacement.replace(pending,target);
            } else if(exists() || !pending.renameTo(file)) throw new IOException("Could not commit the shared vault.");
        } catch(GeneralSecurityException error) { throw new IOException("Shared vault encryption is unavailable.",error); }
        finally { wipe(key); wipe(plaintext); wipe(ciphertext); wipe(first); wipe(second); if(pending.exists()) pending.delete(); }
    }
    Passwords open(char[] master) throws IOException {
        return open(master,null);
    }
    byte[] fingerprint() throws IOException {
        File source=file.exists()?file:previous;
        long size=source.length();
        if(size<HEADER+16 || size>MAX_SIZE) throw new IOException("Invalid shared vault file.");
        byte[] bytes=new byte[(int)size];
        try(DataInputStream input=new DataInputStream(new FileInputStream(source))) {
            input.readFully(bytes);
            if(input.read()!=-1) throw new IOException("The shared vault changed.");
            return java.security.MessageDigest.getInstance("SHA-256").digest(bytes);
        } catch(GeneralSecurityException error) { throw new IOException(error); }
        finally { wipe(bytes); }
    }
    Passwords open(char[] master,VaultKeyCache keys) throws IOException {
        validate(master,false);
        byte[] bytes=null, key=null, plaintext=null;
        char[] passkeys=null, profiles=null;
        boolean transferred=false;
        try {
            File source=file.exists()?file:previous;
            long size=source.length();
            if(size<HEADER+16 || size>MAX_SIZE) throw new IOException("Invalid shared vault file.");
            bytes=new byte[(int)size];
            try(DataInputStream input=new DataInputStream(new FileInputStream(source))) {
                input.readFully(bytes); if(input.read()!=-1) throw new IOException("The shared vault changed.");
            }
            ByteBuffer header=ByteBuffer.wrap(bytes);
            byte[] magic=new byte[8]; header.get(magic);
            if(!Arrays.equals(magic,MAGIC) || header.getInt()!=1 || header.getInt()!=ITERATIONS)
                throw new IOException("Unsupported shared vault format.");
            byte[] salt=new byte[16], nonce=new byte[12]; header.get(salt); header.get(nonce);
            if(header.getInt()!=bytes.length-HEADER) throw new IOException("Invalid shared vault length.");
            key=keys==null?derive(master,salt):keys.derive(VaultKeyCache.MASTER,master,salt);
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE,new SecretKeySpec(key,"AES"),new GCMParameterSpec(128,nonce));
            cipher.updateAAD(bytes,0,HEADER); plaintext=cipher.doFinal(bytes,HEADER,bytes.length-HEADER);
            ByteBuffer payload=ByteBuffer.wrap(plaintext);
            if(payload.remaining()<12 || payload.getInt()!=1) throw new IOException("Invalid shared vault contents.");
            passkeys=readPassword(payload); profiles=readPassword(payload);
            if(payload.hasRemaining()) throw new IOException("Unexpected shared vault contents.");
            Passwords result=new Passwords(passkeys,profiles); transferred=true; return result;
        } catch(GeneralSecurityException | RuntimeException error) { throw new IOException("Could not unlock the shared vault.",error); }
        finally { wipe(bytes); wipe(key); wipe(plaintext); if(!transferred) { wipe(passkeys); wipe(profiles); } }
    }
    private static char[] readPassword(ByteBuffer input) throws IOException {
        if(input.remaining()<4) throw new IOException("Missing wrapped password.");
        int length=input.getInt();
        if(length<1 || length>4096 || length>input.remaining()) throw new IOException("Invalid wrapped password.");
        byte[] bytes=new byte[length]; input.get(bytes);
        CharBuffer decoded=null;
        try {
            decoded=StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes));
            if(decoded.remaining()<1 || decoded.remaining()>1024) throw new IOException("Invalid wrapped password.");
            char[] result=new char[decoded.remaining()]; decoded.get(result); return result;
        } finally { wipe(bytes); if(decoded!=null && decoded.hasArray()) wipe(decoded.array()); }
    }
    private static byte[] utf8(char[] value) throws IOException {
        ByteBuffer encoded=StandardCharsets.UTF_8.newEncoder().encode(CharBuffer.wrap(value));
        try { byte[] result=new byte[encoded.remaining()]; encoded.get(result); return result; }
        finally { if(encoded.hasArray()) wipe(encoded.array()); }
    }
    private static byte[] derive(char[] password,byte[] salt) throws GeneralSecurityException {
        PBEKeySpec spec=new PBEKeySpec(password,salt,ITERATIONS,256);
        try { return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1").generateSecret(spec).getEncoded(); }
        finally { spec.clearPassword(); }
    }
    private static void validate(char[] password,boolean creating) throws IOException {
        if(password==null || password.length<(creating?PasswordPolicy.MIN_LENGTH:1) || password.length>1024)
            throw new IOException("Invalid vault password length.");
    }
    private static void wipe(byte[] value) { if(value!=null) Arrays.fill(value,(byte)0); }
    private static void wipe(char[] value) { if(value!=null) Arrays.fill(value,'\0'); }
}
