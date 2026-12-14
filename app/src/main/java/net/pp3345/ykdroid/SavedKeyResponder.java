package net.pp3345.ykdroid;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import net.pp3345.ykdroid.backup.HmacProfile;
import net.pp3345.ykdroid.yubikey.HmacChallenge;

/** HMAC behavior of the app's variable-length physical-key profiles. Caller handles user approval. */
final class SavedKeyResponder {
    static byte[] respond(String profileId,byte[] challenge,long expectedSession) throws IOException {
        synchronized(VaultSession.class) {
            if(!VaultSession.isUnlocked() || VaultSession.generation()!=expectedSession)
                throw new IOException("The vault session expired.");
            HmacProfile profile=null; byte[] secret=null;
            try {
                profile=VaultSession.copyProfile(profileId); secret=profile.getSecret();
                return calculate(secret,challenge);
            } catch(IllegalStateException error) { throw new IOException("Saved key unavailable.",error); }
            finally { if(secret!=null) Arrays.fill(secret,(byte)0); if(profile!=null) profile.destroy(); }
        }
    }
    static byte[] calculate(byte[] secret,byte[] challenge) throws IOException {
        if(secret==null || secret.length!=HmacProfile.SECRET_LENGTH || !HmacChallenge.isValid(challenge))
            throw new IOException("Invalid HMAC request.");
        byte[] wire=null;
        try {
            wire=HmacChallenge.prepare(challenge);
            // LT64 uses the final wire byte as padding. Match the physical key even for
            // full-length challenges, where its trailing delimiter run is truncated.
            int length=wire.length; byte delimiter=wire[wire.length-1];
            while(length>0 && wire[length-1]==delimiter) length--;
            Mac mac=Mac.getInstance("HmacSHA1"); mac.init(new SecretKeySpec(secret,"HmacSHA1"));
            mac.update(wire,0,length); return mac.doFinal();
        } catch(GeneralSecurityException | net.pp3345.ykdroid.yubikey.InvalidChallengeException error) {
            throw new IOException("Could not answer the key request.",error);
        } finally { if(wire!=null) Arrays.fill(wire,(byte)0); }
    }
}
