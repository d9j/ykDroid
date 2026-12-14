package net.pp3345.ykdroid.fido;

import org.junit.Test;
import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPrivateKeySpec;
import java.util.Map;
import static org.junit.Assert.*;

public class PasskeyCredentialTest {
    @Test public void importsRfc6979P256KeyAndVerifiesIndependentSignatureVector() throws Exception {
        // RFC6979 A.2.5, SHA256/sample; independent public point and signature values.
        byte[] x=CborTest.hex("60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6");
        byte[] y=CborTest.hex("7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299");
        AlgorithmParameters parameters=AlgorithmParameters.getInstance("EC");parameters.init(new ECGenParameterSpec("secp256r1"));
        byte[] pkcs8=KeyFactory.getInstance("EC").generatePrivate(new ECPrivateKeySpec(new BigInteger(
                "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",16),
                parameters.getParameterSpec(ECParameterSpec.class))).getEncoded();
        Map<Object,Object> record=CtapAuthenticatorTest.map(1L,"example.com",2L,"alice",3L,"Alice",4L,new byte[]{1},
                5L,new byte[32],6L,pkcs8,7L,x,8L,y,9L,true,10L,false);
        PasskeyCredential credential=PasskeyCredential.fromRecord(record,false);
        assertEquals(0,credential.getCreatedAt()); assertEquals(-1,credential.getLastUsedAt());
        Signature verifier=Signature.getInstance("SHA256withECDSA");verifier.initVerify(CtapAuthenticatorTest.publicKey(x,y));
        verifier.update("sample".getBytes("US-ASCII"));
        assertTrue(verifier.verify(CborTest.hex("3046022100efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"+
                "022100f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8")));
        verifier.initVerify(CtapAuthenticatorTest.publicKey(x,y));verifier.update("sample".getBytes("US-ASCII"));
        assertTrue(verifier.verify(credential.sign("sample".getBytes("US-ASCII"))));
        assertArrayEquals(new byte[pkcs8.length],pkcs8);
        assertArrayEquals(x,(byte[])credential.cosePublicKey().get(-2L));
        credential.destroy();assertThrows(java.security.GeneralSecurityException.class,()->credential.sign(new byte[]{1}));
    }

    @Test public void datesRoundTripWithoutCountingKeyValidationAsUseAndRejectMalformedDates() throws Exception {
        long before=System.currentTimeMillis();
        PasskeyCredential credential=PasskeyCredential.create("example.com","alice","Alice",new byte[]{1},true);
        assertTrue(credential.getCreatedAt()>=before); assertEquals(0,credential.getLastUsedAt());
        PasskeyCredential restored=PasskeyCredential.fromRecord(credential.toRecord(false),true);
        assertEquals(credential.getCreatedAt(),restored.getCreatedAt()); assertEquals(0,restored.getLastUsedAt());
        restored.destroy();
        for(Object invalid:new Object[]{-2L,253402300800000L,"yesterday",null}) {
            Map<Object,Object> record=credential.toRecord(false); record.put(12L,invalid);
            assertThrows(java.io.IOException.class,()->PasskeyCredential.fromRecord(record,true));
        }
        Map<Object,Object> legacy=credential.toRecord(false); legacy.remove(11L); legacy.remove(12L);
        restored=PasskeyCredential.fromRecord(legacy,false);
        assertEquals(0,restored.getCreatedAt()); assertEquals(-1,restored.getLastUsedAt());
        restored.destroy(); credential.destroy();
    }

    @Test public void rejectsMismatchedPublicAndPrivateKeysAndMalformedRecordFlags() throws Exception {
        PasskeyCredential credential=PasskeyCredential.create("example.com","alice","Alice",new byte[]{1},true);
        Map<Object,Object> record=credential.toRecord(false);
        ((byte[])record.get(7L))[0]^=1;
        final Map<Object,Object> damaged=record;
        assertThrows(Exception.class,()->PasskeyCredential.fromRecord(damaged,false));
        record=credential.toRecord(false);record.put(10L,"true");
        final Map<Object,Object> malformed=record;
        assertThrows(java.io.IOException.class,()->PasskeyCredential.fromRecord(malformed,true));
        credential.destroy();
    }
}
