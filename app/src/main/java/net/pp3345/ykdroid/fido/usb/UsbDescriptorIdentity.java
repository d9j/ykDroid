package net.pp3345.ykdroid.fido.usb;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Owns reversible USB gadget descriptor changes, including writes that fail after changing
 * configfs. Snapshots original vendor/product/class/string attributes and restores them in
 * reverse order on teardown without overwriting unrelated external changes.
 */
final class UsbDescriptorIdentity {
    // Kept for backwards-compatible identity tests.
    static final String PROTOTYPE_VENDOR = "0x1d6b";
    static final String PROTOTYPE_PRODUCT = "0x0104";

    // Standard YubiKey 5 USB identities so Windows/macOS/Linux browsers, udev, KeePassXC,
    // and ykman recognize the emulated composite hardware key cleanly.
    static final String YUBIKEY_VENDOR = "0x1050";
    static final String YUBIKEY_PRODUCT_FIDO = "0x0402";
    static final String YUBIKEY_PRODUCT_OTP_FIDO = "0x0403";
    static final String YUBIKEY_BCD_DEVICE = "0x0543";
    static final String YUBIKEY_MANUFACTURER = "Yubico";
    static final String YUBIKEY_PRODUCT_NAME_OTP_FIDO = "YubiKey OTP+FIDO";
    static final String YUBIKEY_PRODUCT_NAME_FIDO = "YubiKey FIDO";

    interface Store {
        String read(String attribute) throws IOException;
        void write(String attribute, String value) throws IOException;
        default boolean exists(String attribute) { return true; }
    }

    private static final class Entry {
        final String attribute;
        final String original;
        final String temporary;
        final boolean hexId;
        boolean attempted;

        Entry(String attribute, String original, String temporary, boolean hexId) {
            this.attribute = attribute;
            this.original = original;
            this.temporary = temporary;
            this.hexId = hexId;
        }
    }

    private final Store store;
    private final List<Entry> entries;
    private boolean applied;

    private UsbDescriptorIdentity(Store store, List<Entry> entries) {
        this.store = store;
        this.entries = entries;
    }

    /** Captures only idVendor/idProduct with the legacy prototype identity. */
    static UsbDescriptorIdentity capture(Store store) throws IOException {
        return capture(store, PROTOTYPE_VENDOR, PROTOTYPE_PRODUCT, false);
    }

    /**
     * Captures the current USB gadget identity for a hardware-key emulation session.
     * When {@code fullProfile} is true, also snapshots and prepares bcdDevice, composite
     * device class/subclass/protocol (0x00/0x00/0x00 for Windows usbccgp.sys), os_desc/use
     * (disabled so ADB/MTP MS OS descriptors do not hijack HID drivers), and USB strings.
     */
    static UsbDescriptorIdentity capture(Store store, String targetVendor, String targetProduct,
                                         boolean fullProfile) throws IOException {
        String vendor = validHex16(store.read("idVendor"));
        String product = validHex16(store.read("idProduct"));
        if (same(vendor, targetVendor, true) && same(product, targetProduct, true)) {
            throw new IOException("The temporary USB security-key identity is already in use.");
        }
        List<Entry> list = new ArrayList<>();
        list.add(new Entry("idVendor", vendor, targetVendor, true));
        list.add(new Entry("idProduct", product, targetProduct, true));
        if (fullProfile) {
            Map<String, String> extras = new LinkedHashMap<>();
            extras.put("bcdDevice", YUBIKEY_BCD_DEVICE);
            extras.put("bDeviceClass", "0x00");
            extras.put("bDeviceSubClass", "0x00");
            extras.put("bDeviceProtocol", "0x00");
            extras.put("os_desc/use", "0");
            boolean hasOtp = same(targetProduct, YUBIKEY_PRODUCT_OTP_FIDO, true);
            extras.put("strings/0x409/manufacturer", YUBIKEY_MANUFACTURER);
            extras.put("strings/0x409/product", hasOtp ? YUBIKEY_PRODUCT_NAME_OTP_FIDO : YUBIKEY_PRODUCT_NAME_FIDO);
            for (Map.Entry<String, String> pair : extras.entrySet()) {
                String attr = pair.getKey();
                if (!store.exists(attr)) continue;
                try {
                    String current = store.read(attr);
                    if (current == null) continue;
                    boolean isHex = pair.getValue().startsWith("0x");
                    if (!same(current, pair.getValue(), isHex)) {
                        list.add(new Entry(attr, current, pair.getValue(), isHex));
                    }
                } catch (IOException ignored) {
                    // Optional attribute unreadable on this kernel; skip safely.
                }
            }
        }
        return new UsbDescriptorIdentity(store, Collections.unmodifiableList(list));
    }

    synchronized void verifyUnchanged() throws IOException {
        for (Entry entry : entries) {
            requireValue(entry, entry.original);
        }
    }

    /** Call only while the gadget is unbound. */
    synchronized void apply() throws IOException {
        if (applied) throw new IOException("USB identity was already changed.");
        for (Entry entry : entries) {
            if (entry.attempted) throw new IOException("USB identity was already changed.");
        }
        verifyUnchanged();
        for (Entry entry : entries) {
            // Mark ownership before writing: a failed write may still have mutated configfs.
            entry.attempted = true;
            store.write(entry.attribute, entry.temporary);
            requireValue(entry, entry.temporary);
        }
        applied = true;
    }

    synchronized void verifyOwned() throws IOException {
        for (Entry entry : entries) {
            requireOwned(entry);
        }
    }

    /** Call only while the gadget is unbound. Never overwrites an unrelated descriptor value. */
    synchronized void restore() throws IOException {
        verifyOwned();
        IOException failure = null;
        for (int i = entries.size() - 1; i >= 0; i--) {
            Entry entry = entries.get(i);
            try {
                if (entry.attempted) restoreAttribute(entry);
                entry.attempted = false;
            } catch (IOException error) {
                if (failure == null) failure = error;
            }
        }
        if (failure != null) throw failure;
    }

    private void restoreAttribute(Entry entry) throws IOException {
        String current = readValidated(entry);
        if (same(current, entry.original, entry.hexId)) return;
        if (!same(current, entry.temporary, entry.hexId)) {
            throw new IOException("USB descriptor changed outside this session.");
        }
        store.write(entry.attribute, entry.original);
        requireValue(entry, entry.original);
    }

    private void requireValue(Entry entry, String expected) throws IOException {
        if (!same(readValidated(entry), expected, entry.hexId)) {
            throw new IOException("USB descriptor changed outside this session.");
        }
    }

    private void requireOwned(Entry entry) throws IOException {
        String current = readValidated(entry);
        if (!same(current, entry.original, entry.hexId)
                && (!entry.attempted || !same(current, entry.temporary, entry.hexId))) {
            throw new IOException("USB descriptor changed outside this session.");
        }
    }

    private String readValidated(Entry entry) throws IOException {
        String value = store.read(entry.attribute);
        if (value == null) throw new IOException("Invalid USB descriptor identity.");
        if ("idVendor".equals(entry.attribute) || "idProduct".equals(entry.attribute)) {
            return validHex16(value);
        }
        return value;
    }

    private static String validHex16(String value) throws IOException {
        if (value == null || !value.matches("0[xX][0-9a-fA-F]{4}")) {
            throw new IOException("Invalid USB descriptor identity.");
        }
        return value;
    }

    private static boolean same(String first, String second, boolean hex) {
        if (first == null || second == null) return false;
        if (hex) {
            try {
                return Integer.decode(first.trim()).intValue() == Integer.decode(second.trim()).intValue();
            } catch (NumberFormatException ignored) {
                return first.equalsIgnoreCase(second);
            }
        }
        return first.equalsIgnoreCase(second);
    }
}
