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
