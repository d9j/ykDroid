package net.pp3345.ykdroid.fido.usb;

import org.junit.Test;

import static org.junit.Assert.*;

public final class FunctionFsHidDescriptorsTest {
	@Test public void otpDescriptorsMatchFunctionFsV2LayoutForFsHsAndSs() {
		byte[] blob = FunctionFsHidDescriptors.otpDescriptors();
		assertEquals(FunctionFsHidDescriptors.FUNCTIONFS_DESCRIPTORS_MAGIC_V2, le32(blob, 0));
		assertEquals(blob.length, le32(blob, 4));
		assertEquals(7, le32(blob, 8)); // FS | HS | SS
		assertEquals(3, le32(blob, 12)); // fs_count: intf + hid + ep_in
		assertEquals(3, le32(blob, 16)); // hs_count
		assertEquals(4, le32(blob, 20)); // ss_count: + ss_ep_comp
		// First FS interface descriptor starts at offset 24: HID Boot Keyboard (3/1/1), 1 ep.
		assertEquals(9, blob[24] & 0xff);
		assertEquals(FunctionFsHidDescriptors.USB_DT_INTERFACE, blob[25] & 0xff);
		assertEquals(1, blob[28] & 0xff);
		assertEquals(FunctionFsHidDescriptors.USB_CLASS_HID, blob[29] & 0xff);
		assertEquals(1, blob[30] & 0xff);
		assertEquals(1, blob[31] & 0xff);
	}

	@Test public void fidoDescriptorsMatchFunctionFsV2LayoutForFsHsAndSs() {
		byte[] blob = FunctionFsHidDescriptors.fidoDescriptors();
		assertEquals(FunctionFsHidDescriptors.FUNCTIONFS_DESCRIPTORS_MAGIC_V2, le32(blob, 0));
		assertEquals(blob.length, le32(blob, 4));
		assertEquals(7, le32(blob, 8));
		assertEquals(4, le32(blob, 12)); // fs_count: intf + hid + ep_in + ep_out
		assertEquals(4, le32(blob, 16));
		assertEquals(6, le32(blob, 20)); // ss_count: + 2 ss_ep_comp
		assertEquals(2, blob[28] & 0xff); // 2 endpoints
		assertEquals(FunctionFsHidDescriptors.USB_CLASS_HID, blob[29] & 0xff);
		assertEquals(0, blob[30] & 0xff);
		assertEquals(0, blob[31] & 0xff);
	}

	@Test public void stringsBlobAndSetupEventParsingAreLittleEndian() {
		byte[] strings = FunctionFsHidDescriptors.strings("Yubico YubiKey OTP");
		assertEquals(FunctionFsHidDescriptors.FUNCTIONFS_STRINGS_MAGIC, le32(strings, 0));
		assertEquals(strings.length, le32(strings, 4));
		assertEquals(1, le32(strings, 8));
		assertEquals(1, le32(strings, 12));
		assertEquals(0x0409, (strings[16] & 0xff) | ((strings[17] & 0xff) << 8));
		assertEquals(0, strings[strings.length - 1]);

		byte[] rawEvent = new byte[]{
				(byte) 0x81, 0x06, 0x00, 0x22, 0x00, 0x00, 0x47, 0x00,
				FunctionFsHidDescriptors.EVENT_SETUP, 0, 0, 0
		};
		FunctionFsHidDescriptors.SetupEvent event = FunctionFsHidDescriptors.parseEvent(rawEvent, 0);
		assertEquals(FunctionFsHidDescriptors.EVENT_SETUP, event.type);
		assertTrue(event.isIn());
		assertEquals(FunctionFsHidDescriptors.USB_TYPE_STANDARD, event.requestType());
		assertEquals(FunctionFsHidDescriptors.USB_REQ_GET_DESCRIPTOR, event.bRequest);
		assertEquals(0x2200, event.wValue);
		assertEquals(0x47, event.wLength);
	}

	private static int le32(byte[] data, int offset) {
		return (data[offset] & 0xff)
				| ((data[offset + 1] & 0xff) << 8)
				| ((data[offset + 2] & 0xff) << 16)
				| ((data[offset + 3] & 0xff) << 24);
	}
}
