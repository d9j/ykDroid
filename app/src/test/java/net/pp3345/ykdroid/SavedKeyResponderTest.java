package net.pp3345.ykdroid;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import net.pp3345.ykdroid.backup.HmacProfile;
import org.junit.After;
import org.junit.Test;
import static org.junit.Assert.*;

public class SavedKeyResponderTest {
    @After public void cleanup() { VaultSession.lock(); }
    @Test public void matchesRfc2202HmacSha1Vector() throws Exception {
        byte[] secret=new byte[20]; Arrays.fill(secret,(byte)0x0b);
        byte[] result=SavedKeyResponder.calculate(secret,"Hi There".getBytes(StandardCharsets.US_ASCII));
        byte[] expected={(byte)0xb6,0x17,0x31,(byte)0x86,0x55,0x05,0x72,0x64,(byte)0xe2,(byte)0x8b,(byte)0xc0,(byte)0xb6,
                (byte)0xfb,0x37,(byte)0x8c,(byte)0x8e,(byte)0xf1,0x46,(byte)0xbe,0x00};
        assertArrayEquals(expected,result);
    }
    @Test public void preservesEveryShortChallengeIncludingTrailingZeroes() throws Exception {
        byte[] secret=new byte[20]; Arrays.fill(secret,(byte)0xaa);
        for(int size=1;size<64;size++) {
            byte[] challenge=new byte[size]; Arrays.fill(challenge,(byte)7); challenge[size-1]=0;
            byte[] original=challenge.clone();
            assertArrayEquals(hmac(secret,challenge),SavedKeyResponder.calculate(secret,challenge));
            assertArrayEquals(original,challenge);
        }
    }
    @Test public void fullLengthMatchesPhysicalVariableLengthTruncation() throws Exception {
        byte[] secret=new byte[20], challenge=new byte[64];
        Arrays.fill(challenge,(byte)3); challenge[60]=9;
        assertArrayEquals(hmac(secret,Arrays.copyOf(challenge,61)),SavedKeyResponder.calculate(secret,challenge));
        Arrays.fill(challenge,(byte)0);
        assertArrayEquals(hmac(secret,new byte[0]),SavedKeyResponder.calculate(secret,challenge));
    }
    @Test public void requiresCurrentUnlockedSessionAndCorrectProfile() throws Exception {
        HmacProfile profile=HmacProfile.generate("KeePass",2,true); byte[] challenge={1,2,3}, secret=profile.getSecret();
        VaultSession.unlock(Collections.singletonList(profile),"internal".toCharArray()); long generation=VaultSession.generation();
        assertArrayEquals(hmac(secret,challenge),SavedKeyResponder.respond(profile.getId(),challenge,generation));
        assertArrayEquals(secret,profile.getSecret());
        assertThrows(IOException.class,()->SavedKeyResponder.respond("missing",challenge,generation));
        assertThrows(IOException.class,()->SavedKeyResponder.respond(profile.getId(),challenge,generation-1));
        VaultSession.lock();
        assertThrows(IOException.class,()->SavedKeyResponder.respond(profile.getId(),challenge,generation));
        HmacProfile replacement=HmacProfile.generate("New session",2,true);
        VaultSession.unlock(Collections.singletonList(replacement),"internal".toCharArray());
        assertThrows(IOException.class,()->SavedKeyResponder.respond(replacement.getId(),challenge,generation));
        Arrays.fill(secret,(byte)0);
    }
    @Test public void rejectsInvalidInputs() {
        for(byte[] challenge:new byte[][]{null,new byte[0],new byte[65]})
            assertThrows(IOException.class,()->SavedKeyResponder.calculate(new byte[20],challenge));
        for(byte[] secret:new byte[][]{null,new byte[19],new byte[21]})
            assertThrows(IOException.class,()->SavedKeyResponder.calculate(secret,new byte[]{1}));
    }
    private static byte[] hmac(byte[] secret,byte[] challenge) throws Exception {
        Mac mac=Mac.getInstance("HmacSHA1"); mac.init(new SecretKeySpec(secret,"HmacSHA1")); return mac.doFinal(challenge);
    }
}
