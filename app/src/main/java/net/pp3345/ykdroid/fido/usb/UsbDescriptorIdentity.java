package net.pp3345.ykdroid.fido.usb;

import java.io.IOException;

/** Owns reversible descriptor changes, including a write that fails after changing configfs. */
final class UsbDescriptorIdentity {
    // Local prototype identity from Linux's g_multi. A distributed product needs its own allocated ID.
    static final String PROTOTYPE_VENDOR = "0x1d6b";
    static final String PROTOTYPE_PRODUCT = "0x0104";

    interface Store {
        String read(String attribute) throws IOException;
        void write(String attribute, String value) throws IOException;
    }

    private final Store store;
    private final String originalVendor;
    private final String originalProduct;
    private boolean attemptedVendor;
    private boolean attemptedProduct;
    private boolean applied;

    private UsbDescriptorIdentity(Store store, String vendor, String product) {
        this.store = store;
        originalVendor = vendor;
        originalProduct = product;
    }

    static UsbDescriptorIdentity capture(Store store) throws IOException {
        String vendor = validId(store.read("idVendor"));
        String product = validId(store.read("idProduct"));
        if (same(vendor, PROTOTYPE_VENDOR) && same(product, PROTOTYPE_PRODUCT))
            throw new IOException("The USB prototype identity is already in use.");
        return new UsbDescriptorIdentity(store, vendor, product);
    }

    synchronized void verifyUnchanged() throws IOException {
        requireValue("idVendor", originalVendor);
        requireValue("idProduct", originalProduct);
    }

    /** Call only while the gadget is unbound. */
    synchronized void apply() throws IOException {
        if (applied || attemptedVendor || attemptedProduct) throw new IOException("USB identity was already changed.");
        verifyUnchanged();
        // Set ownership before writing: a failed write may still have changed the attribute.
        attemptedVendor = true;
        store.write("idVendor", PROTOTYPE_VENDOR);
        requireValue("idVendor", PROTOTYPE_VENDOR);
        attemptedProduct = true;
        store.write("idProduct", PROTOTYPE_PRODUCT);
        requireValue("idProduct", PROTOTYPE_PRODUCT);
        applied = true;
    }

    synchronized void verifyOwned() throws IOException {
        requireOwned("idVendor", originalVendor, PROTOTYPE_VENDOR, attemptedVendor);
        requireOwned("idProduct", originalProduct, PROTOTYPE_PRODUCT, attemptedProduct);
    }

    /** Call only while the gadget is unbound. Never overwrites an unrelated descriptor value. */
    synchronized void restore() throws IOException {
        verifyOwned();
        IOException failure = null;
        try {
            if (attemptedProduct) restoreAttribute("idProduct", originalProduct, PROTOTYPE_PRODUCT);
            attemptedProduct = false;
        } catch (IOException error) { failure = error; }
        try {
            if (attemptedVendor) restoreAttribute("idVendor", originalVendor, PROTOTYPE_VENDOR);
            attemptedVendor = false;
        } catch (IOException error) { if (failure == null) failure = error; }
        if (failure != null) throw failure;
    }

    private void restoreAttribute(String attribute, String original, String temporary) throws IOException {
        String current = validId(store.read(attribute));
        if (same(current, original)) return;
        if (!same(current, temporary)) throw new IOException("USB descriptor changed outside this session.");
        store.write(attribute, original);
        requireValue(attribute, original);
    }

    private void requireValue(String attribute, String expected) throws IOException {
        if (!same(validId(store.read(attribute)), expected))
            throw new IOException("USB descriptor changed outside this session.");
    }

    private void requireOwned(String attribute, String original, String temporary, boolean attempted) throws IOException {
        String current = validId(store.read(attribute));
        if (!same(current, original) && (!attempted || !same(current, temporary)))
            throw new IOException("USB descriptor changed outside this session.");
    }

    private static String validId(String value) throws IOException {
        if (value == null || !value.matches("0[xX][0-9a-fA-F]{4}")) throw new IOException("Invalid USB descriptor identity.");
        return value;
    }

    private static boolean same(String first, String second) { return first.equalsIgnoreCase(second); }
}
