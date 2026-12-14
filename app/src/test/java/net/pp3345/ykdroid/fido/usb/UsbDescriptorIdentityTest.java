package net.pp3345.ykdroid.fido.usb;

import org.junit.Test;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.Assert.*;

public class UsbDescriptorIdentityTest {
    @Test public void appliesPrototypeIdentityAndRestoresOriginalInReverseOrder() throws IOException {
        Store store = new Store();
        UsbDescriptorIdentity identity = UsbDescriptorIdentity.capture(store);
        identity.apply();
        assertEquals(UsbDescriptorIdentity.PROTOTYPE_VENDOR, store.values.get("idVendor"));
        assertEquals(UsbDescriptorIdentity.PROTOTYPE_PRODUCT, store.values.get("idProduct"));
        identity.verifyOwned();
        identity.restore();
        assertOriginal(store);
        assertEquals(Arrays.asList("idVendor", "idProduct", "idProduct", "idVendor"), store.writes);
        identity.restore();
        assertEquals(4, store.writes.size());
    }

    @Test public void rejectsDescriptorChangeAfterSnapshotBeforeAnyWrite() throws IOException {
        Store store = new Store();
        UsbDescriptorIdentity identity = UsbDescriptorIdentity.capture(store);
        store.values.put("idProduct", "0x1234");
        fails(identity::apply);
        assertTrue(store.writes.isEmpty());
    }

    @Test public void restoresVendorWhenProductWriteFailsWithoutChangingProduct() throws IOException {
        Store store = new Store();
        UsbDescriptorIdentity identity = UsbDescriptorIdentity.capture(store);
        store.failAt = 2;
        fails(identity::apply);
        identity.restore();
        assertOriginal(store);
        assertEquals(Arrays.asList("idVendor", "idProduct", "idVendor"), store.writes);
    }

    @Test public void restoresFailedWriteThatChangedVendorBeforeThrowing() throws IOException {
        Store store = new Store();
        UsbDescriptorIdentity identity = UsbDescriptorIdentity.capture(store);
        store.failAt = 1;
        store.changeBeforeFailure = true;
        fails(identity::apply);
        identity.restore();
        assertOriginal(store);
    }

    @Test public void restoresFailedWriteThatChangedProductBeforeThrowing() throws IOException {
        Store store = new Store();
        UsbDescriptorIdentity identity = UsbDescriptorIdentity.capture(store);
        store.failAt = 2;
        store.changeBeforeFailure = true;
        fails(identity::apply);
        identity.restore();
        assertOriginal(store);
    }

    @Test public void foreignDescriptorPreventsRestorationWrites() throws IOException {
        Store store = new Store();
        UsbDescriptorIdentity identity = UsbDescriptorIdentity.capture(store);
        identity.apply();
        store.values.put("idProduct", "0x1234");
        fails(identity::verifyOwned);
        fails(identity::restore);
        assertEquals(2, store.writes.size());
        assertEquals("0x1234", store.values.get("idProduct"));
    }

    @Test public void doesNotClaimTemporaryValueSetBeforeThisOwnerAttemptedIt() throws IOException {
        Store store = new Store();
        UsbDescriptorIdentity identity = UsbDescriptorIdentity.capture(store);
        store.values.put("idVendor", UsbDescriptorIdentity.PROTOTYPE_VENDOR);
        fails(identity::verifyOwned);
        fails(identity::restore);
        assertTrue(store.writes.isEmpty());
    }

    @Test public void restorationTriesBothOwnedFieldsWhenOneWriteFailsAndCanRetry() throws IOException {
        Store store = new Store();
        UsbDescriptorIdentity identity = UsbDescriptorIdentity.capture(store);
        identity.apply();
        store.failAt = 3;
        fails(identity::restore);
        assertEquals("0x18d1", store.values.get("idVendor"));
        assertEquals(UsbDescriptorIdentity.PROTOTYPE_PRODUCT, store.values.get("idProduct"));
        identity.restore();
        assertOriginal(store);
    }

    @Test public void refusesExistingPrototypeIdentityWithoutWrites() throws IOException {
        Store store = new Store();
        store.values.put("idVendor", UsbDescriptorIdentity.PROTOTYPE_VENDOR);
        store.values.put("idProduct", UsbDescriptorIdentity.PROTOTYPE_PRODUCT);
        fails(() -> UsbDescriptorIdentity.capture(store));
        assertTrue(store.writes.isEmpty());
    }

    @Test public void rejectsMalformedSnapshotWithoutWrites() throws IOException {
        Store store = new Store();
        store.values.put("idVendor", "0x18d1\nextra");
        fails(() -> UsbDescriptorIdentity.capture(store));
        assertTrue(store.writes.isEmpty());
    }

    @Test public void preservesOriginalFormattingAndAcceptsEquivalentKernelHexCase() throws IOException {
        Store store = new Store();
        store.values.put("idVendor", "0X18D1");
        UsbDescriptorIdentity identity = UsbDescriptorIdentity.capture(store);
        store.values.put("idVendor", "0x18d1");
        identity.apply();
        identity.restore();
        assertEquals("0X18D1", store.values.get("idVendor"));
    }

    @Test public void fullYubiKeyProfileAppliesAndRestoresCompositeDescriptorsAndStrings() throws IOException {
        Store store = new Store();
        store.values.put("bcdDevice", "0x0409");
        store.values.put("bDeviceClass", "0xef");
        store.values.put("bDeviceSubClass", "0x02");
        store.values.put("bDeviceProtocol", "0x01");
        store.values.put("os_desc/use", "1");
        store.values.put("strings/0x409/manufacturer", "Xiaomi");
        store.values.put("strings/0x409/product", "Mi 9");

        UsbDescriptorIdentity identity = UsbDescriptorIdentity.capture(store,
                UsbDescriptorIdentity.YUBIKEY_VENDOR,
                UsbDescriptorIdentity.YUBIKEY_PRODUCT_OTP_FIDO, true);
        identity.apply();
        assertEquals(UsbDescriptorIdentity.YUBIKEY_VENDOR, store.values.get("idVendor"));
        assertEquals(UsbDescriptorIdentity.YUBIKEY_PRODUCT_OTP_FIDO, store.values.get("idProduct"));
        assertEquals(UsbDescriptorIdentity.YUBIKEY_BCD_DEVICE, store.values.get("bcdDevice"));
        assertEquals("0x00", store.values.get("bDeviceClass"));
        assertEquals("0x00", store.values.get("bDeviceSubClass"));
        assertEquals("0x00", store.values.get("bDeviceProtocol"));
        assertEquals("0", store.values.get("os_desc/use"));
        assertEquals(UsbDescriptorIdentity.YUBIKEY_MANUFACTURER, store.values.get("strings/0x409/manufacturer"));
        assertEquals(UsbDescriptorIdentity.YUBIKEY_PRODUCT_NAME_OTP_FIDO, store.values.get("strings/0x409/product"));

        identity.verifyOwned();
        identity.restore();
        assertOriginal(store);
        assertEquals("0x0409", store.values.get("bcdDevice"));
        assertEquals("0xef", store.values.get("bDeviceClass"));
        assertEquals("0x02", store.values.get("bDeviceSubClass"));
        assertEquals("0x01", store.values.get("bDeviceProtocol"));
        assertEquals("1", store.values.get("os_desc/use"));
        assertEquals("Xiaomi", store.values.get("strings/0x409/manufacturer"));
        assertEquals("Mi 9", store.values.get("strings/0x409/product"));
    }

    private static void assertOriginal(Store store) {
        assertEquals("0x18d1", store.values.get("idVendor"));
        assertEquals("0x4ee7", store.values.get("idProduct"));
    }

    private interface IoAction { void run() throws IOException; }

    private static void fails(IoAction action) {
        try { action.run(); fail("Expected an ownership/write failure."); }
        catch (IOException expected) { }
    }

    private static final class Store implements UsbDescriptorIdentity.Store {
        final Map<String, String> values = new HashMap<>();
        final List<String> writes = new ArrayList<>();
        int failAt = -1;
        boolean changeBeforeFailure;

        Store() {
            values.put("idVendor", "0x18d1");
            values.put("idProduct", "0x4ee7");
        }

        @Override public String read(String attribute) { return values.get(attribute); }

        @Override public void write(String attribute, String value) throws IOException {
            writes.add(attribute);
            if (writes.size() == failAt) {
                if (changeBeforeFailure) values.put(attribute, value);
                throw new IOException("Simulated configfs failure.");
            }
            values.put(attribute, value);
        }
    }
}
