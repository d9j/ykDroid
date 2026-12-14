package net.pp3345.ykdroid.fido.usb;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

/**
 * Pure-Java binary builders and parsers for Linux FunctionFS (v2) HID interfaces.
 * Enables full userspace EP0 control handling (including 8-byte YubiKey OTP Feature Reports
 * and a kernel-independent FIDO2 CTAPHID fallback when CONFIG_USB_CONFIGFS_F_HID is absent).
 */
public final class FunctionFsHidDescriptors {
	static final int FUNCTIONFS_DESCRIPTORS_MAGIC_V2 = 3;
	static final int FUNCTIONFS_STRINGS_MAGIC = 2;
	static final int FUNCTIONFS_HAS_FS_DESC = 1;
	static final int FUNCTIONFS_HAS_HS_DESC = 2;
	static final int FUNCTIONFS_HAS_SS_DESC = 4;

	static final int EVENT_SIZE = 12;
	static final int EVENT_BIND = 0;
	static final int EVENT_UNBIND = 1;
	static final int EVENT_ENABLE = 2;
	static final int EVENT_DISABLE = 3;
	static final int EVENT_SETUP = 4;
	static final int EVENT_SUSPEND = 5;
	static final int EVENT_RESUME = 6;

	static final int USB_DIR_IN = 0x80;
	static final int USB_TYPE_MASK = 0x60;
	static final int USB_TYPE_STANDARD = 0x00;
	static final int USB_TYPE_CLASS = 0x20;
	static final int USB_REQ_GET_DESCRIPTOR = 0x06;
	static final int USB_DT_INTERFACE = 0x04;
	static final int USB_DT_ENDPOINT = 0x05;
	static final int USB_DT_HID = 0x21;
	static final int USB_DT_REPORT = 0x22;
	static final int USB_DT_SS_ENDPOINT_COMP = 0x30;
	static final int USB_CLASS_HID = 0x03;
	static final int USB_ENDPOINT_XFER_INT = 0x03;

	static final int HID_REQ_GET_REPORT = 0x01;
	static final int HID_REQ_GET_IDLE = 0x02;
	static final int HID_REQ_GET_PROTOCOL = 0x03;
	static final int HID_REQ_SET_REPORT = 0x09;
	static final int HID_REQ_SET_IDLE = 0x0a;
	static final int HID_REQ_SET_PROTOCOL = 0x0b;

	/** FIDO Alliance CTAPHID report descriptor (Usage Page 0xF1D0, Usage 0x01, 64-byte IN/OUT). */
	static final byte[] FIDO_REPORT_DESCRIPTOR = {
			0x06, (byte) 0xd0, (byte) 0xf1, 0x09, 0x01, (byte) 0xa1, 0x01,
			0x09, 0x20, 0x15, 0x00, 0x26, (byte) 0xff, 0x00, 0x75, 0x08,
			(byte) 0x95, 0x40, (byte) 0x81, 0x02,
			0x09, 0x21, 0x15, 0x00, 0x26, (byte) 0xff, 0x00, 0x75, 0x08,
			(byte) 0x95, 0x40, (byte) 0x91, 0x02, (byte) 0xc0
	};

	/** YubiKey OTP Boot Keyboard (8-byte IN, 1-byte LED OUT) + 8-byte Feature Report descriptor. */
	static final byte[] OTP_REPORT_DESCRIPTOR = {
			0x05, 0x01, 0x09, 0x06, (byte) 0xa1, 0x01,
			0x05, 0x07, 0x19, (byte) 0xe0, 0x29, (byte) 0xe7,
			0x15, 0x00, 0x25, 0x01, 0x75, 0x01, (byte) 0x95, 0x08, (byte) 0x81, 0x02,
			(byte) 0x95, 0x01, 0x75, 0x08, (byte) 0x81, 0x01,
			(byte) 0x95, 0x05, 0x75, 0x01, 0x05, 0x08, 0x19, 0x01, 0x29, 0x05, (byte) 0x91, 0x02,
			(byte) 0x95, 0x01, 0x75, 0x03, (byte) 0x91, 0x01,
			(byte) 0x95, 0x06, 0x75, 0x08, 0x15, 0x00, 0x25, 0x65,
			0x05, 0x07, 0x19, 0x00, 0x29, 0x65, (byte) 0x81, 0x00,
			0x09, 0x03, 0x75, 0x08, (byte) 0x95, 0x08, (byte) 0xb1, 0x02,
			(byte) 0xc0
	};

	public static byte[] fidoReportDescriptor() {
		return FIDO_REPORT_DESCRIPTOR.clone();
	}

	public static byte[] otpReportDescriptor() {
		return OTP_REPORT_DESCRIPTOR.clone();
	}

	private FunctionFsHidDescriptors() { }

	static final class SetupEvent {
		final int type;
		final int bmRequestType;
		final int bRequest;
		final int wValue;
		final int wIndex;
		final int wLength;

		SetupEvent(int type, int bmRequestType, int bRequest, int wValue, int wIndex, int wLength) {
			this.type = type;
			this.bmRequestType = bmRequestType;
			this.bRequest = bRequest;
			this.wValue = wValue;
			this.wIndex = wIndex;
			this.wLength = wLength;
		}

		boolean isIn() { return (bmRequestType & USB_DIR_IN) != 0; }
		int requestType() { return bmRequestType & USB_TYPE_MASK; }
	}

	static SetupEvent parseEvent(byte[] buffer, int offset) {
		int bmRequestType = buffer[offset] & 0xff;
		int bRequest = buffer[offset + 1] & 0xff;
		int wValue = (buffer[offset + 2] & 0xff) | ((buffer[offset + 3] & 0xff) << 8);
		int wIndex = (buffer[offset + 4] & 0xff) | ((buffer[offset + 5] & 0xff) << 8);
		int wLength = (buffer[offset + 6] & 0xff) | ((buffer[offset + 7] & 0xff) << 8);
		int type = buffer[offset + 8] & 0xff;
		return new SetupEvent(type, bmRequestType, bRequest, wValue, wIndex, wLength);
	}

	/** 9-byte class-specific HID descriptor matching the given report descriptor length. */
	static byte[] hidDescriptor(int reportDescriptorLength) {
		return new byte[]{
				9, USB_DT_HID,
				0x11, 0x01, // bcdHID 1.11
				0x00,       // bCountryCode
				0x01,       // bNumDescriptors
				USB_DT_REPORT,
				(byte) (reportDescriptorLength & 0xff),
				(byte) ((reportDescriptorLength >>> 8) & 0xff)
		};
	}

	/** FunctionFS v2 descriptors for a YubiKey OTP Boot Keyboard + Feature Report interface. */
	static byte[] otpDescriptors() {
		return buildDescriptors(1, 1, 8, false, OTP_REPORT_DESCRIPTOR.length, 10, 7);
	}

	/** FunctionFS v2 descriptors for a FIDO2 CTAPHID (64-byte IN + 64-byte OUT) interface. */
	static byte[] fidoDescriptors() {
		return buildDescriptors(0, 0, 64, true, FIDO_REPORT_DESCRIPTOR.length, 5, 6);
	}

	/** FunctionFS strings blob with a single US English (0x0409) interface string. */
	static byte[] strings(String interfaceLabel) {
		byte[] label = interfaceLabel.getBytes(StandardCharsets.UTF_8);
		int total = 16 + 2 + label.length + 1;
		ByteArrayOutputStream out = new ByteArrayOutputStream(total);
		le32(out, FUNCTIONFS_STRINGS_MAGIC);
		le32(out, total);
		le32(out, 1); // str_count
		le32(out, 1); // lang_count
		le16(out, 0x0409);
		out.write(label, 0, label.length);
		out.write(0);
		return out.toByteArray();
	}

	private static byte[] buildDescriptors(int subclass, int protocol, int maxPacketSize,
			boolean includeOutEndpoint, int reportDescLength, int fsInterval, int hsInterval) {
		int numEndpoints = includeOutEndpoint ? 2 : 1;
		int fsCount = 2 + numEndpoints; // interface + hid + ep(s)
		int hsCount = fsCount;
		int ssCount = 2 + numEndpoints * 2; // each endpoint adds 1 SS companion descriptor
		byte[] hid = hidDescriptor(reportDescLength);

		ByteArrayOutputStream body = new ByteArrayOutputStream();
		le32(body, fsCount);
		le32(body, hsCount);
		le32(body, ssCount);
		// Full-Speed descriptors
		writeInterfaceSet(body, subclass, protocol, maxPacketSize, includeOutEndpoint, hid, fsInterval, false);
		// High-Speed descriptors
		writeInterfaceSet(body, subclass, protocol, maxPacketSize, includeOutEndpoint, hid, hsInterval, false);
		// SuperSpeed descriptors
		writeInterfaceSet(body, subclass, protocol, maxPacketSize, includeOutEndpoint, hid, hsInterval, true);

		byte[] payload = body.toByteArray();
		int totalLength = 12 + payload.length;
		ByteArrayOutputStream full = new ByteArrayOutputStream(totalLength);
		le32(full, FUNCTIONFS_DESCRIPTORS_MAGIC_V2);
		le32(full, totalLength);
		le32(full, FUNCTIONFS_HAS_FS_DESC | FUNCTIONFS_HAS_HS_DESC | FUNCTIONFS_HAS_SS_DESC);
		full.write(payload, 0, payload.length);
		return full.toByteArray();
	}

	private static void writeInterfaceSet(ByteArrayOutputStream out, int subclass, int protocol,
			int maxPacketSize, boolean includeOutEndpoint, byte[] hid, int interval, boolean superSpeed) {
		// usb_interface_descriptor (9 bytes)
		out.write(9);
		out.write(USB_DT_INTERFACE);
		out.write(0); // bInterfaceNumber (assigned dynamically by composite driver)
		out.write(0); // bAlternateSetting
		out.write(includeOutEndpoint ? 2 : 1);
		out.write(USB_CLASS_HID);
		out.write(subclass);
		out.write(protocol);
		out.write(1); // iInterface = string #1
		// usb_hid_descriptor (9 bytes)
		out.write(hid, 0, hid.length);
		// Interrupt IN endpoint (7 bytes)
		writeEndpoint(out, USB_DIR_IN | 1, maxPacketSize, interval, superSpeed);
		if (includeOutEndpoint) {
			// Interrupt OUT endpoint (7 bytes)
			writeEndpoint(out, 2, maxPacketSize, interval, superSpeed);
		}
	}

	private static void writeEndpoint(ByteArrayOutputStream out, int address, int maxPacketSize,
			int interval, boolean superSpeed) {
		out.write(7);
		out.write(USB_DT_ENDPOINT);
		out.write(address);
		out.write(USB_ENDPOINT_XFER_INT);
		le16(out, maxPacketSize);
		out.write(interval);
		if (superSpeed) {
			// usb_ss_ep_comp_descriptor (6 bytes)
			out.write(6);
			out.write(USB_DT_SS_ENDPOINT_COMP);
			out.write(0); // bMaxBurst
			out.write(0); // bmAttributes
			le16(out, maxPacketSize); // wBytesPerInterval
		}
	}

	private static void le16(ByteArrayOutputStream out, int value) {
		out.write(value & 0xff);
		out.write((value >>> 8) & 0xff);
	}

	private static void le32(ByteArrayOutputStream out, int value) {
		out.write(value & 0xff);
		out.write((value >>> 8) & 0xff);
		out.write((value >>> 16) & 0xff);
		out.write((value >>> 24) & 0xff);
	}
}
