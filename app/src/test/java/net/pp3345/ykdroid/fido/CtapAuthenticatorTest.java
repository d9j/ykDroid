package net.pp3345.ykdroid.fido;

import org.junit.Before;
import org.junit.After;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.GeneralSecurityException;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.HashMap;
import java.util.List;
import static org.junit.Assert.*;

public class CtapAuthenticatorTest {
    @Rule public TemporaryFolder directory = new TemporaryFolder();
    private PasskeyVault vault;
    private CtapAuthenticator authenticator;
    private final byte[] clientHash = CborTest.hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");

    @Before public void setUp() throws Exception {
        vault = new PasskeyVault(directory.newFolder()); vault.enroll("a secure password".toCharArray());
        authenticator = new CtapAuthenticator(vault);
    }
    @After public void close() { authenticator.cancel(); vault.lock(); }

    @Test public void emitsCapabilitiesWithoutUnsupportedClaims() throws Exception {
        Map<?,?> info = (Map<?,?>) Cbor.decode(authenticator.getInfo());
        assertEquals(Collections.singletonList("FIDO_2_0"), info.get(1L));
        assertEquals(true, ((Map<?,?>)info.get(4L)).get("uv"));
        assertEquals(128L, info.get(8L));
        assertFalse(((Map<?,?>)info.get(4L)).containsKey("clientPin"));
        assertFalse(info.containsKey(2L));
        assertFalse(info.containsKey(9L));
        assertArrayEquals(authenticator.getInfo(), Arrays.copyOfRange(authenticator.handle(new byte[]{4},null),1,
                authenticator.getInfo().length+1));

        CtapAuthenticator usbAuth = new CtapAuthenticator(vault, null, Collections.singletonList("usb"));
        Map<?,?> usbInfo = (Map<?,?>) Cbor.decode(usbAuth.getInfo());
        assertEquals(Collections.singletonList("usb"), usbInfo.get(9L));
    }

    @Test public void registrationAndAssertionVerifyUsingIndependentPublicKeyReconstruction() throws Exception {
        byte[] create = create("example.com", "alice", true);
        Map<?,?> registration = response(approved(create));
        assertTrue(vault.listCredentials().get(0).getCreatedAt()>0);
        assertEquals(0,vault.listCredentials().get(0).getLastUsedAt());
        assertEquals("none", registration.get(1L)); assertTrue(((Map<?,?>)registration.get(3L)).isEmpty());
        byte[] authData = (byte[])registration.get(2L);
        assertArrayEquals(MessageDigest.getInstance("SHA-256").digest("example.com".getBytes("UTF-8")), Arrays.copyOf(authData,32));
        assertEquals(0x4d, authData[32]&255); // UP, UV, BE, AT; no BS.
        assertArrayEquals(new byte[4], Arrays.copyOfRange(authData,33,37));
        assertArrayEquals(new byte[16], Arrays.copyOfRange(authData,37,53));
        assertEquals(32, ((authData[53]&255)<<8)|(authData[54]&255));
        byte[] id=Arrays.copyOfRange(authData,55,87);
        Map<?,?> cose=(Map<?,?>)Cbor.decode(Arrays.copyOfRange(authData,87,authData.length));
        assertEquals(2L,cose.get(1L)); assertEquals(-7L,cose.get(3L)); assertEquals(1L,cose.get(-1L));
        PublicKey publicKey = publicKey((byte[])cose.get(-2L),(byte[])cose.get(-3L));
        byte[] login = assertion("example.com",id);
        Map<?,?> asserted = response(approved(login));
        long used=vault.listCredentials().get(0).getLastUsedAt(); assertTrue(used>0);
        assertEquals(0x27,status(authenticator.handle(login,null)));
        assertEquals(used,vault.listCredentials().get(0).getLastUsedAt());
        byte[] assertionData=(byte[])asserted.get(2L);
        assertEquals(37,assertionData.length); assertEquals(0x0d,assertionData[32]&255);
        Signature verify=Signature.getInstance("SHA256withECDSA"); verify.initVerify(publicKey);
        verify.update(assertionData); verify.update(clientHash); assertTrue(verify.verify((byte[])asserted.get(3L)));
        verify.initVerify(publicKey); verify.update(assertionData); byte[] wrong=clientHash.clone();wrong[0]^=1;
        verify.update(wrong); assertFalse(verify.verify((byte[])asserted.get(3L)));
        assertArrayEquals(id,(byte[])((Map<?,?>)asserted.get(1L)).get("id"));
        assertEquals("alice",((Map<?,?>)asserted.get(4L)).get("name"));
        vault.markBackupExported();
        byte[] backedUpData=(byte[])response(approved(login)).get(2L);
        assertEquals(0x1d,backedUpData[32]&255); // UP+UV+BE+BS after confirmed backup export.
    }

    @Test public void registrationsStayPortableWhileLegacyDeviceBoundRecordsRemainDeletable() throws Exception {
        HardwareFake hardware=new HardwareFake();
        PasskeyVault hardwareVault=new PasskeyVault(directory.newFolder(),hardware);
        hardwareVault.enroll("a hardware vault password".toCharArray());
        CtapAuthenticator device=new CtapAuthenticator(hardwareVault,hardware);
        byte[] create=create("hardware.example","alice",true);
        Map<?,?> registration=response(device.handle(create,CtapAuthenticator.Approval.afterSystemDeviceAuthentication(create)));
        assertEquals("none",registration.get(1L)); assertTrue(((Map<?,?>)registration.get(3L)).isEmpty());
        byte[] authData=(byte[])registration.get(2L);
        assertEquals(0x4d,authData[32]&255); // UP, UV, BE, AT; portable and backup eligible.
        PasskeyCredential portable=hardwareVault.listCredentials().get(0);
        assertFalse(portable.isDeviceBound()); assertTrue(portable.isBackupEligible());

        PasskeyCredential legacy=hardware.createLegacyCredential("legacy.example","legacy-user");
        hardwareVault.add(legacy); assertTrue(hardware.contains(legacy.getHardwareAlias()));

        byte[] backup=hardwareVault.exportBackup("a portable backup password".toCharArray());
        PasskeyVault restored=new PasskeyVault(directory.newFolder());
        restored.enroll("a different local password".toCharArray());
        assertEquals(1,restored.importBackup(backup,"a portable backup password".toCharArray()));
        assertEquals(1,restored.listCredentials().size());
        assertFalse(restored.listCredentials().get(0).isDeviceBound());

        byte[] id=legacy.getCredentialId();
        hardwareVault.lock(); hardwareVault.unlock("a hardware vault password".toCharArray());
        CtapAuthenticator afterUnlock=new CtapAuthenticator(hardwareVault,hardware);
        byte[] login=assertion("legacy.example",id);
        Map<?,?> asserted=response(afterUnlock.handle(login,CtapAuthenticator.Approval.afterSystemDeviceAuthentication(login)));
        assertEquals(0x05,((byte[])asserted.get(2L))[32]&255); // UP+UV, still no backup flags.
        String alias=legacy.getHardwareAlias();
        assertTrue(hardwareVault.delete(id,()->{})); assertFalse(hardware.contains(alias));
        device.cancel(); afterUnlock.cancel(); restored.lock(); hardwareVault.lock();
    }

    @Test public void requiresFreshBoundSingleUseApprovalAndLockedVaultNeverSigns() throws Exception {
        byte[] command=create("example.com","alice",true);
        assertEquals(0x27,status(authenticator.handle(command,null)));
        CtapAuthenticator.Approval approval=CtapAuthenticator.Approval.afterSystemDeviceAuthentication(command);
        byte[] changed=create("other.example","alice",true);
        assertEquals(0x27,status(authenticator.handle(changed,approval)));
        assertEquals(0,status(authenticator.handle(command,approval)));
        assertEquals(0x27,status(authenticator.handle(command,approval)));
        vault.lock(); assertEquals(0x27,status(approved(command)));
    }

    @Test public void scopesAllowAndExcludeListsToRpAndSkipsNonresidentDiscovery() throws Exception {
        approved(create("example.com","alice",false));
        byte[] id=vault.listCredentials().get(0).getCredentialId();
        assertEquals(0x2e,status(approved(assertion("other.example",id))));
        assertEquals(0x2e,status(approved(command(2,map(1L,"example.com",2L,clientHash)))));
        assertEquals(0,status(approved(assertion("example.com",id))));
        Map<Object,Object> excluded=createParameters("example.com","alice",true);
        excluded.put(5L,Collections.singletonList(map("type","public-key","id",id)));
        assertEquals(0x19,status(approved(command(1,excluded))));
        excluded.put(2L,map("id","other.example"));
        assertEquals(0,status(approved(command(1,excluded))));
    }

    @Test public void supportsResidentAccountEnumerationAndCancellation() throws Exception {
        approved(create("example.com","alice",true)); approved(create("example.com","bob",true));
        byte[] request=command(2,map(1L,"example.com",2L,clientHash,5L,map("uv",true)));
        Map<?,?> first=response(approved(request)); assertEquals(2L,first.get(5L));
        Map<?,?> second=response(authenticator.handle(new byte[]{8},null));
        assertFalse(second.containsKey(5L));
        assertFalse(Arrays.equals((byte[])((Map<?,?>)first.get(1L)).get("id"),(byte[])((Map<?,?>)second.get(1L)).get("id")));
        assertEquals(0x30,status(authenticator.handle(new byte[]{8},null)));
        approved(request); authenticator.cancel(); assertEquals(0x30,status(authenticator.handle(new byte[]{8},null)));
        approved(request); vault.lock(); assertEquals(0x30,status(authenticator.handle(new byte[]{8},null)));
    }

    @Test public void silentPreflightFindsAllowListWithoutApprovalSigningOrUseHistory() throws Exception {
        Map<?,?> registration=response(approved(create("example.com","alice",true)));
        byte[] authData=(byte[])registration.get(2L);
        byte[] id=Arrays.copyOfRange(authData,55,87);
        byte[] request=command(2,map(1L,"example.com",2L,clientHash,
                3L,Collections.singletonList(map("type","public-key","id",id)),
                5L,map("uv",false,"up",false)));
        CtapAuthenticator.RequestInfo info=authenticator.inspect(request);
        assertFalse(info.requiresUserPresence()); assertEquals("",info.getUserName());
        Map<?,?> result=response(authenticator.handle(request,null));
        assertEquals(0,((byte[])result.get(2L))[32]&255);
        assertArrayEquals(CborTest.hex("3006020101020101"),(byte[])result.get(3L));
        assertFalse(result.containsKey(4L));
        assertEquals(0,vault.listCredentials().get(0).getLastUsedAt());
        byte[] missing=id.clone();missing[0]^=1;
        byte[] missingRequest=command(2,map(1L,"example.com",2L,clientHash,
                3L,Collections.singletonList(map("type","public-key","id",missing)),5L,map("up",false)));
        assertEquals(0x2e,status(authenticator.handle(missingRequest,null)));
        assertEquals(0x2e,status(authenticator.handle(command(2,map(1L,"example.com",2L,clientHash,
                5L,map("up",false))),null)));
    }

    @Test public void replacesResidentAccountAtomicallyOnlyAfterFreshApproval() throws Exception {
        byte[] originalRequest=create("example.com","alice",true);approved(originalRequest);
        byte[] originalId=vault.listCredentials().get(0).getCredentialId();
        assertEquals(0x27,status(authenticator.handle(originalRequest,null)));
        assertArrayEquals(originalId,vault.listCredentials().get(0).getCredentialId());
        assertEquals(0,status(approved(originalRequest)));
        assertEquals(1,vault.listCredentials().size());
        assertFalse(Arrays.equals(originalId,vault.listCredentials().get(0).getCredentialId()));
        assertEquals(0x2e,status(approved(assertion("example.com",originalId))));
    }

    @Test public void ignoresUnsupportedExtensionsExtraMetadataAndNonCanonicalClientMapOrder() throws Exception {
        Map<Object,Object> parameters = createParameters("ext.example", "alice", true);
        parameters.put(2L, map("id", "ext.example", "name", "Ext Example", "icon", "https://ext.example/icon.png"));
        parameters.put(3L, map("id", "alice".getBytes(java.nio.charset.StandardCharsets.UTF_8),
                "name", "alice", "displayName", "Alice", "icon", "https://ext.example/avatar.png"));
        parameters.put(6L, map("hmac-secret", true, "credProtect", 2L,
                "prf", map("eval", map("first", new byte[32]))));
        parameters.put(10L, 1L); // CTAP 2.1 enterpriseAttestation parameter
        Map<?,?> registration = response(approved(command(1, parameters)));
        byte[] authData = (byte[]) registration.get(2L);
        assertEquals(0, authData[32] & 0x80); // ED bit clear because extensions were ignored.
        byte[] id = Arrays.copyOfRange(authData, 55, 87);

        // Non-canonical key order in GetAssertion (keys 5, 3, 4, 2, 1 instead of 1, 2, 3, 4, 5) + extensions.
        byte[] nonCanonicalAssertion = CborTest.hex("02a5"
                + "05a1627576f5" // 5: {"uv": true}
                + "04a16b686d61632d736563726574f5" // 4: {"hmac-secret": true}
                + "0381a264747970656a7075626c69632d6b65796269645820" + hexOf(id) // 3: [{"type": "public-key", "id": id}] (unsorted keys!)
                + "025820" + hexOf(clientHash) // 2: clientDataHash
                + "016b6578742e6578616d706c65"); // 1: "ext.example"
        assertEquals(0, status(approved(nonCanonicalAssertion)));
    }

    @Test public void rejectsUnsupportedOptionsExtensionsAlgorithmsAndMalformedCbor() throws Exception {
        Map<Object,Object> parameters=createParameters("example.com","alice",true);
        parameters.put(6L, "not-a-map"); assertEquals(0x11,status(approved(command(1,parameters))));
        parameters.remove(6L); parameters.put(7L,map("unknown",false)); assertEquals(0x2b,status(approved(command(1,parameters))));
        parameters.put(7L,null); assertEquals(0x11,status(approved(command(1,parameters))));
        parameters.put(7L,map("rk",true,"uv",true));parameters.put(4L,Collections.singletonList(map("type","public-key","alg",-257L)));
        assertEquals(0x26,status(approved(command(1,parameters))));
        parameters=createParameters("example.com","alice",true);
        parameters.put(7L,map("rk",true,"uv",true,"up",false));
        assertEquals(0x2c,status(approved(command(1,parameters))));
        assertEquals(0x12,status(authenticator.handle(CborTest.hex("01a201000100"),null)));
        assertEquals(0x39,status(authenticator.handle(new byte[4097],null)));
        assertTrue(vault.listCredentials().isEmpty());
    }

    @Test public void rejectsUntrustedUiTextAndPresenceDoesNotCreateCredentialWithoutSystemProof() throws Exception {
        byte[] invalid=create("https://example.com","alice",true);
        assertThrows(java.io.IOException.class,()->authenticator.inspect(invalid));
        assertEquals(0x02,status(approved(create("example.com","alice\nApprove now",true))));
        byte[] valid=create("example.com","alice",true);
        assertEquals("Create passkey",authenticator.inspect(valid).getOperation());
        assertEquals("example.com",authenticator.inspect(valid).getRpId());
        assertEquals(0x27,status(authenticator.handle(valid,null)));
        assertTrue(vault.listCredentials().isEmpty());
    }

    @Test public void deviceBoundUsbModeCreatesHardwareBackedKeyWithBackupEligibleZero() throws Exception {
        HardwareFake fake = new HardwareFake();
        PasskeyVault hwVault = new PasskeyVault(directory.newFolder(), fake);
        hwVault.enroll("a secure password".toCharArray());
        CtapAuthenticator usbAuth = new CtapAuthenticator(hwVault, fake, Collections.singletonList("usb"), true);

        byte[] mkCmd = create("example.com", "alice", true);
        Map<?, ?> mkResp = response(usbAuth.handle(mkCmd, CtapAuthenticator.Approval.afterSystemDeviceAuthentication(mkCmd)));
        byte[] authData = (byte[]) mkResp.get(2L);
        int flags = authData[32] & 0xff;
        assertEquals("UP+UV+AT set, BE=0, BS=0", 0x01 | 0x04 | 0x40, flags);
        assertEquals(0, flags & 0x08); // BE=0 (single-device hardware key)
        assertEquals(0, flags & 0x10); // BS=0

        PasskeyCredential stored = hwVault.listCredentials().get(0);
        assertTrue(stored.isDeviceBound());
        assertFalse(stored.isBackupEligible());
        assertFalse(stored.isBackedUp());

        byte[] gaCmd = assertion("example.com", stored.getCredentialId());
        Map<?, ?> gaResp = response(usbAuth.handle(gaCmd, CtapAuthenticator.Approval.afterSystemDeviceAuthentication(gaCmd)));
        byte[] gaAuthData = (byte[]) gaResp.get(2L);
        int gaFlags = gaAuthData[32] & 0xff;
        assertEquals("UP+UV set, BE=0, BS=0", 0x01 | 0x04, gaFlags);
        byte[] sig = (byte[]) gaResp.get(3L);
        byte[] signed = Arrays.copyOf(gaAuthData, gaAuthData.length + clientHash.length);
        System.arraycopy(clientHash, 0, signed, gaAuthData.length, clientHash.length);
        Map<?, ?> cose = (Map<?, ?>) Cbor.decode(Arrays.copyOfRange(authData, 55 + stored.getCredentialId().length, authData.length));
        Signature verifier = Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(publicKey((byte[]) cose.get(-2L), (byte[]) cose.get(-3L)));
        verifier.update(signed);
        assertTrue(verifier.verify(sig));
    }

    private byte[] approved(byte[] command) { return authenticator.handle(command,CtapAuthenticator.Approval.afterSystemDeviceAuthentication(command)); }
    private byte[] create(String rp,String name,boolean resident) throws Exception { return command(1,createParameters(rp,name,resident)); }
    private Map<Object,Object> createParameters(String rp,String name,boolean resident) { return map(1L,clientHash,2L,map("id",rp),
            3L,map("id",name.getBytes(java.nio.charset.StandardCharsets.UTF_8),"name",name,"displayName",name),4L,Collections.singletonList(map("type","public-key","alg",-7L)),
            7L,map("rk",resident,"uv",true)); }
    private byte[] assertion(String rp,byte[] id) throws Exception { return command(2,map(1L,rp,2L,clientHash,
            3L,Collections.singletonList(map("type","public-key","id",id)),5L,map("uv",true,"up",true))); }
    private static byte[] command(int code,Map<Object,Object> parameters) throws Exception { byte[] body=Cbor.encode(parameters);
        byte[] command=new byte[body.length+1];command[0]=(byte)code;System.arraycopy(body,0,command,1,body.length);return command; }
    private static String hexOf(byte[] bytes) {
        StringBuilder out = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) out.append(String.format(java.util.Locale.ROOT, "%02x", b & 0xff));
        return out.toString();
    }
    private static int status(byte[] response) { return response[0]&255; }
    private static Map<?,?> response(byte[] response) throws Exception { assertEquals(0,status(response));return (Map<?,?>)Cbor.decode(Arrays.copyOfRange(response,1,response.length)); }
    static Map<Object,Object> map(Object... values) { Map<Object,Object> result=new LinkedHashMap<>();for(int i=0;i<values.length;i+=2)result.put(values[i],values[i+1]);return result; }
    static PublicKey publicKey(byte[] x,byte[] y) throws Exception { AlgorithmParameters parameters=AlgorithmParameters.getInstance("EC");
        parameters.init(new ECGenParameterSpec("secp256r1"));return KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(
            new ECPoint(new BigInteger(1,x),new BigInteger(1,y)),parameters.getParameterSpec(ECParameterSpec.class))); }

    private static final class HardwareFake implements HardwareCredentialProvider {
        private final Map<String,KeyPair> keys=new HashMap<>();
        private int sequence;
        PasskeyCredential createLegacyCredential(String rpId,String userName) throws Exception {
            KeyPairGenerator generator=KeyPairGenerator.getInstance("EC");generator.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair pair=generator.generateKeyPair();String alias=String.format(java.util.Locale.ROOT,"ykdroid.fido.%032x",++sequence);
            keys.put(alias,pair);ECPublicKey key=(ECPublicKey)pair.getPublic();
            byte[] id=new byte[32];Arrays.fill(id,(byte)sequence);
            return PasskeyCredential.fromRecord(map(1L,rpId,2L,userName,3L,userName,
                    4L,userName.getBytes(java.nio.charset.StandardCharsets.UTF_8),5L,id,6L,new byte[0],
                    7L,coordinate(key.getW().getAffineX()),8L,coordinate(key.getW().getAffineY()),
                    9L,true,10L,false,11L,1L,12L,0L,13L,true,14L,alias),false);
        }
        @Override public CreatedKey create() throws GeneralSecurityException {
            KeyPairGenerator generator=KeyPairGenerator.getInstance("EC");generator.initialize(new ECGenParameterSpec("secp256r1"));
            KeyPair pair=generator.generateKeyPair();String alias=String.format(java.util.Locale.ROOT,"ykdroid.fido.%032x",++sequence);
            keys.put(alias,pair);ECPublicKey key=(ECPublicKey)pair.getPublic();
            return new CreatedKey(alias,coordinate(key.getW().getAffineX()),coordinate(key.getW().getAffineY()));
        }
        @Override public byte[] sign(String alias,byte[] message) throws GeneralSecurityException {
            KeyPair pair=keys.get(alias);if(pair==null)throw new GeneralSecurityException("missing key");
            Signature signer=Signature.getInstance("SHA256withECDSA");signer.initSign(pair.getPrivate());signer.update(message);return signer.sign();
        }
        @Override public boolean contains(String alias) { return keys.containsKey(alias); }
        @Override public void delete(String alias) { keys.remove(alias); }
        @Override public void deleteAll() { keys.clear(); }
        private static byte[] coordinate(BigInteger number) {
            byte[] encoded=number.toByteArray(),result=new byte[32];
            System.arraycopy(encoded,Math.max(0,encoded.length-32),result,Math.max(0,32-encoded.length),Math.min(32,encoded.length));
            return result;
        }
    }
}
