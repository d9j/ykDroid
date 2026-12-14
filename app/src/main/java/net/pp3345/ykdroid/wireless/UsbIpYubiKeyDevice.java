package net.pp3345.ykdroid.wireless;

import net.pp3345.ykdroid.fido.usb.FunctionFsHidDescriptors;
import net.pp3345.ykdroid.yubikey.YubiOtpEmulator;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Deque;
import java.util.Iterator;

/**
 * Pure-Java USB/IP v1.1.1 virtual composite YubiKey 5 (VID 0x1050, PID 0x0403, bcdDevice 0x0543):
 * - Interface 0 (EP1 IN 0x81 + EP0 Feature Reports): YubiKey OTP/HMAC-SHA1 Boot Keyboard + 8B Feature Report
 * - Interface 1 (EP2 IN 0x82 / EP2 OUT 0x02): FIDO2 CTAPHID (Usage Page 0xF1D0, 64B packets)
 *
 * Works without Android root by streaming USB/IP URBs over an encrypted Wi-Fi or Bluetooth tunnel
 * to a Windows usbip-win2 client bridge.
 */
public final class UsbIpYubiKeyDevice {
	public static final int USBIP_VERSION = 0x0111;
	public static final int OP_REQ_DEVLIST = 0x8005;
	public static final int OP_REP_DEVLIST = 0x0005;
	public static final int OP_REQ_IMPORT = 0x8003;
	public static final int OP_REP_IMPORT = 0x0003;

	public static final int USBIP_CMD_SUBMIT = 0x00000001;
	public static final int USBIP_CMD_UNLINK = 0x00000002;
	public static final int USBIP_RET_SUBMIT = 0x00000003;
	public static final int USBIP_RET_UNLINK = 0x00000004;

	public static final int USBIP_DIR_OUT = 0;
	public static final int USBIP_DIR_IN = 1;

	public static final int STATUS_OK = 0;
	public static final int STATUS_EPIPE = -32;
	public static final int STATUS_ECONNRESET = -104;

	public static final int VID_YUBICO = 0x1050;
	public static final int PID_YUBIKEY_OTP_FIDO = 0x0403;
	public static final int BCD_DEVICE = 0x0543;
	public static final int USB_SPEED_FULL = 2;
	public static final String BUS_ID = "1-1";
	public static final String DEV_PATH = "/sys/devices/virtual/ykdroid/1-1";

	private static final int HEADER_SIZE = 48;
	private static final int MAX_OUT_DATA = 4096;
	private static final int MAX_PENDING_URBS = 32;
	private static final int MAX_QUEUED_REPORTS = 128;

	private static final int USB_REQ_GET_STATUS = 0x00;
	private static final int USB_REQ_CLEAR_FEATURE = 0x01;
	private static final int USB_REQ_SET_FEATURE = 0x03;
	private static final int USB_REQ_GET_DESCRIPTOR = 0x06;
	private static final int USB_REQ_GET_CONFIGURATION = 0x08;
	private static final int USB_REQ_SET_CONFIGURATION = 0x09;
	private static final int USB_REQ_GET_INTERFACE = 0x0A;
	private static final int USB_REQ_SET_INTERFACE = 0x0B;

	private static final int USB_DT_DEVICE = 0x01;
	private static final int USB_DT_CONFIG = 0x02;
	private static final int USB_DT_STRING = 0x03;
	private static final int USB_DT_HID = 0x21;
	private static final int USB_DT_REPORT = 0x22;

	private static final int HID_REQ_GET_REPORT = 0x01;
	private static final int HID_REQ_GET_IDLE = 0x02;
	private static final int HID_REQ_GET_PROTOCOL = 0x03;
	private static final int HID_REQ_SET_REPORT = 0x09;
	private static final int HID_REQ_SET_IDLE = 0x0A;
	private static final int HID_REQ_SET_PROTOCOL = 0x0B;

	public interface Listener {
		void onSendUsbIpReply(byte[] packet) throws IOException;
		void onFidoOutReport(byte[] report);
		void onOtpSetReport(byte[] report);
		byte[] onOtpGetReport();
	}

	private static final class PendingInUrb {
		final int seqnum;
		final int maxLength;

		PendingInUrb(int seqnum, int maxLength) {
			this.seqnum = seqnum;
			this.maxLength = maxLength;
		}
	}

	private static final byte[] OTP_REPORT_DESC = FunctionFsHidDescriptors.otpReportDescriptor();
	private static final byte[] FIDO_REPORT_DESC = FunctionFsHidDescriptors.fidoReportDescriptor();

	private static final byte[] DEVICE_DESC = new byte[]{
			18, USB_DT_DEVICE,
			0x00, 0x02,       // bcdUSB 2.00
			0x00, 0x00, 0x00, // interface-defined class/subclass/protocol
			64,               // bMaxPacketSize0
			(byte) (VID_YUBICO & 0xff), (byte) (VID_YUBICO >>> 8),
			(byte) (PID_YUBIKEY_OTP_FIDO & 0xff), (byte) (PID_YUBIKEY_OTP_FIDO >>> 8),
			(byte) (BCD_DEVICE & 0xff), (byte) (BCD_DEVICE >>> 8),
			1,                // iManufacturer
			2,                // iProduct
			3,                // iSerialNumber
			1                 // bNumConfigurations
	};

	private static final byte[] OTP_HID_DESC = new byte[]{
			9, USB_DT_HID,
			0x11, 0x01, // bcdHID 1.11
			0x00,       // bCountryCode
			0x01,       // bNumDescriptors
			USB_DT_REPORT,
			(byte) (OTP_REPORT_DESC.length & 0xff),
			(byte) ((OTP_REPORT_DESC.length >>> 8) & 0xff)
	};

	private static final byte[] FIDO_HID_DESC = new byte[]{
			9, USB_DT_HID,
			0x11, 0x01, // bcdHID 1.11
			0x00,       // bCountryCode
			0x01,       // bNumDescriptors
			USB_DT_REPORT,
			(byte) (FIDO_REPORT_DESC.length & 0xff),
			(byte) ((FIDO_REPORT_DESC.length >>> 8) & 0xff)
	};

	private static final byte[] CONFIG_DESC = buildConfigDescriptor();

	private final Listener listener;
	private final String serialString;
	private final Object stateLock = new Object();
	private final Object sendLock = new Object();
	private final Deque<PendingInUrb> pendingOtpIn = new ArrayDeque<>();
	private final Deque<PendingInUrb> pendingFidoIn = new ArrayDeque<>();
	private final Deque<byte[]> queuedFidoReports = new ArrayDeque<>();
	private int currentConfiguration = 1;
	private final int[] idleRate = new int[2];
	private final int[] hidProtocol = new int[]{1, 1};

	public UsbIpYubiKeyDevice(Listener listener) {
		this(listener, "20260001");
	}

	public UsbIpYubiKeyDevice(Listener listener, String serialString) {
		this.listener = listener;
		this.serialString = serialString == null || serialString.isEmpty() ? "20260001" : serialString;
	}

	/** Builds a complete OP_REP_DEVLIST response advertising this virtual YubiKey 5. */
	public static byte[] buildDevListReply() {
		ByteArrayOutputStream out = new ByteArrayOutputStream(332);
		writeShortBE(out, USBIP_VERSION);
		writeShortBE(out, OP_REP_DEVLIST);
		writeIntBE(out, 0); // status OK
		writeIntBE(out, 1); // 1 exported device
		writeUsbIpDeviceInfo(out);
		// Interface 0: HID Boot Keyboard (YubiKey OTP)
		out.write(0x03); out.write(0x01); out.write(0x01); out.write(0x00);
		// Interface 1: HID FIDO2 CTAPHID
		out.write(0x03); out.write(0x00); out.write(0x00); out.write(0x00);
		return out.toByteArray();
	}

	/** Builds a complete OP_REP_IMPORT response (320 bytes on success, 8 bytes on failure). */
	public static byte[] buildImportReply(boolean ok) {
		ByteArrayOutputStream out = new ByteArrayOutputStream(ok ? 320 : 8);
		writeShortBE(out, USBIP_VERSION);
		writeShortBE(out, OP_REP_IMPORT);
		writeIntBE(out, ok ? 0 : 1);
		if (ok) writeUsbIpDeviceInfo(out);
		return out.toByteArray();
	}

	public void reset() {
		synchronized (stateLock) {
			pendingOtpIn.clear();
			pendingFidoIn.clear();
			while (!queuedFidoReports.isEmpty()) {
				Arrays.fill(queuedFidoReports.removeFirst(), (byte) 0);
			}
			currentConfiguration = 1;
			idleRate[0] = 0;
			idleRate[1] = 0;
			hidProtocol[0] = 1;
			hidProtocol[1] = 1;
		}
	}

	/** Queues or immediately transmits a 64-byte CTAPHID response report over EP2 IN (0x82). */
	public void sendFidoInReport(byte[] report) throws IOException {
		byte[] packet = new byte[64];
		if (report != null) {
			System.arraycopy(report, 0, packet, 0, Math.min(report.length, 64));
		}
		PendingInUrb target = null;
		synchronized (stateLock) {
			if (!pendingFidoIn.isEmpty()) {
				target = pendingFidoIn.removeFirst();
			} else {
				if (queuedFidoReports.size() >= MAX_QUEUED_REPORTS) {
					Arrays.fill(queuedFidoReports.removeFirst(), (byte) 0);
				}
				queuedFidoReports.addLast(packet);
				return;
			}
		}
		int len = Math.min(packet.length, Math.max(0, target.maxLength));
		try {
			sendReply(buildRetSubmit(target.seqnum, STATUS_OK, len, packet, len));
		} finally {
			Arrays.fill(packet, (byte) 0);
		}
	}

	/** Handles one complete USB/IP URB frame (CMD_SUBMIT or CMD_UNLINK) from the Windows bridge. */
	public void handleUrb(byte[] packet) throws IOException {
		if (packet == null || packet.length < HEADER_SIZE) {
			throw new IOException("Truncated USB/IP URB header");
		}
		int command = readIntBE(packet, 0);
		int seqnum = readIntBE(packet, 4);
		if (command == USBIP_CMD_SUBMIT) {
			int direction = readIntBE(packet, 12);
			int ep = readIntBE(packet, 16) & 0x0f;
			int transferLen = readIntBE(packet, 24);
			if (transferLen < 0 || transferLen > MAX_OUT_DATA) {
				sendReply(buildRetSubmit(seqnum, STATUS_EPIPE, 0, null, 0));
				return;
			}
			byte[] outData = null;
			if (direction == USBIP_DIR_OUT && transferLen > 0) {
				if (packet.length < HEADER_SIZE + transferLen) {
					throw new IOException("Truncated USB/IP OUT payload");
				}
				outData = Arrays.copyOfRange(packet, HEADER_SIZE, HEADER_SIZE + transferLen);
			}
			try {
				if (ep == 0) {
					handleControlSubmit(seqnum, direction, transferLen, packet, outData);
				} else if (ep == 1 && direction == USBIP_DIR_IN) {
					handleOtpInSubmit(seqnum, transferLen);
				} else if (ep == 2 && direction == USBIP_DIR_IN) {
					handleFidoInSubmit(seqnum, transferLen);
				} else if (ep == 2 && direction == USBIP_DIR_OUT) {
					handleFidoOutSubmit(seqnum, outData);
				} else {
					sendReply(buildRetSubmit(seqnum, STATUS_EPIPE, 0, null, 0));
				}
			} finally {
				if (outData != null) Arrays.fill(outData, (byte) 0);
			}
		} else if (command == USBIP_CMD_UNLINK) {
			int unlinkSeqnum = readIntBE(packet, 20);
			boolean unlinked = removePendingUrb(unlinkSeqnum);
			sendReply(buildRetUnlink(seqnum, unlinked ? STATUS_ECONNRESET : STATUS_OK));
		} else {
			throw new IOException("Unsupported USB/IP command: 0x" + Integer.toHexString(command));
		}
	}

	private void handleControlSubmit(int seqnum, int direction, int transferLen,
	                                 byte[] packet, byte[] outData) throws IOException {
		int bmRequestType = packet[40] & 0xff;
		int bRequest = packet[41] & 0xff;
		int wValue = (packet[42] & 0xff) | ((packet[43] & 0xff) << 8);
		int wIndex = (packet[44] & 0xff) | ((packet[45] & 0xff) << 8);
		int wLength = (packet[46] & 0xff) | ((packet[47] & 0xff) << 8);
		int maxIn = Math.min(wLength, transferLen);
		int reqType = bmRequestType & 0x60;
		boolean isIn = (bmRequestType & 0x80) != 0;

		if (reqType == 0x00) { // Standard USB request
			if (bRequest == USB_REQ_GET_DESCRIPTOR && isIn) {
				byte[] desc = getDescriptor(bmRequestType, wValue, wIndex);
				if (desc == null) {
					sendReply(buildRetSubmit(seqnum, STATUS_EPIPE, 0, null, 0));
				} else {
					int actual = Math.min(desc.length, maxIn);
					sendReply(buildRetSubmit(seqnum, STATUS_OK, actual, desc, actual));
				}
				return;
			}
			if (bRequest == USB_REQ_SET_CONFIGURATION && !isIn) {
				int cfg = wValue & 0xff;
				if (cfg == 0 || cfg == 1) {
					synchronized (stateLock) { currentConfiguration = cfg; }
					sendReply(buildRetSubmit(seqnum, STATUS_OK, 0, null, 0));
				} else {
					sendReply(buildRetSubmit(seqnum, STATUS_EPIPE, 0, null, 0));
				}
				return;
			}
			if (bRequest == USB_REQ_GET_CONFIGURATION && isIn) {
				byte[] data;
				synchronized (stateLock) { data = new byte[]{(byte) currentConfiguration}; }
				int actual = Math.min(1, maxIn);
				sendReply(buildRetSubmit(seqnum, STATUS_OK, actual, data, actual));
				return;
			}
			if (bRequest == USB_REQ_SET_INTERFACE && !isIn) {
				if ((wIndex == 0 || wIndex == 1) && wValue == 0) {
					sendReply(buildRetSubmit(seqnum, STATUS_OK, 0, null, 0));
				} else {
					sendReply(buildRetSubmit(seqnum, STATUS_EPIPE, 0, null, 0));
				}
				return;
			}
			if (bRequest == USB_REQ_GET_INTERFACE && isIn) {
				if (wIndex == 0 || wIndex == 1) {
					byte[] data = new byte[]{0};
					int actual = Math.min(1, maxIn);
					sendReply(buildRetSubmit(seqnum, STATUS_OK, actual, data, actual));
				} else {
					sendReply(buildRetSubmit(seqnum, STATUS_EPIPE, 0, null, 0));
				}
				return;
			}
			if (bRequest == USB_REQ_GET_STATUS && isIn) {
				byte[] data = new byte[]{0, 0};
				int actual = Math.min(2, maxIn);
				sendReply(buildRetSubmit(seqnum, STATUS_OK, actual, data, actual));
				return;
			}
			if ((bRequest == USB_REQ_CLEAR_FEATURE || bRequest == USB_REQ_SET_FEATURE) && !isIn) {
				sendReply(buildRetSubmit(seqnum, STATUS_OK, 0, null, 0));
				return;
			}
			sendReply(buildRetSubmit(seqnum, STATUS_EPIPE, 0, null, 0));
			return;
		}

		if (reqType == 0x20 && (wIndex == 0 || wIndex == 1)) { // HID Class request
			if (bRequest == HID_REQ_SET_IDLE && !isIn) {
				synchronized (stateLock) { idleRate[wIndex] = (wValue >>> 8) & 0xff; }
				sendReply(buildRetSubmit(seqnum, STATUS_OK, 0, null, 0));
				return;
			}
			if (bRequest == HID_REQ_GET_IDLE && isIn) {
				byte[] data;
				synchronized (stateLock) { data = new byte[]{(byte) idleRate[wIndex]}; }
				int actual = Math.min(1, maxIn);
				sendReply(buildRetSubmit(seqnum, STATUS_OK, actual, data, actual));
				return;
			}
			if (bRequest == HID_REQ_SET_PROTOCOL && !isIn) {
				synchronized (stateLock) { hidProtocol[wIndex] = wValue & 0xff; }
				sendReply(buildRetSubmit(seqnum, STATUS_OK, 0, null, 0));
				return;
			}
			if (bRequest == HID_REQ_GET_PROTOCOL && isIn) {
				byte[] data;
				synchronized (stateLock) { data = new byte[]{(byte) hidProtocol[wIndex]}; }
				int actual = Math.min(1, maxIn);
				sendReply(buildRetSubmit(seqnum, STATUS_OK, actual, data, actual));
				return;
			}
			if (bRequest == HID_REQ_SET_REPORT && !isIn) {
				int reportType = (wValue >>> 8) & 0xff; // 2=Output, 3=Feature
				int actual = outData == null ? 0 : outData.length;
				if (wIndex == 0 && reportType == 3 && outData != null) {
					if (outData.length == YubiOtpEmulator.FEATURE_REPORT_SIZE) {
						listener.onOtpSetReport(outData.clone());
					} else if (outData.length == YubiOtpEmulator.FEATURE_REPORT_SIZE + 1 && outData[0] == 0) {
						listener.onOtpSetReport(Arrays.copyOfRange(outData, 1, 1 + YubiOtpEmulator.FEATURE_REPORT_SIZE));
					}
				} else if (wIndex == 1 && reportType == 2 && outData != null && outData.length == 64) {
					sendReply(buildRetSubmit(seqnum, STATUS_OK, actual, null, 0));
					listener.onFidoOutReport(outData.clone());
					return;
				}
				sendReply(buildRetSubmit(seqnum, STATUS_OK, actual, null, 0));
				return;
			}
			if (bRequest == HID_REQ_GET_REPORT && isIn) {
				int reportType = (wValue >>> 8) & 0xff; // 1=Input, 3=Feature
				byte[] data;
				if (wIndex == 0 && reportType == 3) {
					byte[] otp = listener.onOtpGetReport();
					data = (otp != null && otp.length == YubiOtpEmulator.FEATURE_REPORT_SIZE)
							? otp : new byte[YubiOtpEmulator.FEATURE_REPORT_SIZE];
				} else if (wIndex == 0) {
					data = new byte[8];
				} else {
					data = new byte[64];
				}
				int actual = Math.min(data.length, maxIn);
				try {
					sendReply(buildRetSubmit(seqnum, STATUS_OK, actual, data, actual));
				} finally {
					Arrays.fill(data, (byte) 0);
				}
				return;
			}
		}

		sendReply(buildRetSubmit(seqnum, STATUS_EPIPE, 0, null, 0));
	}

	private byte[] getDescriptor(int bmRequestType, int wValue, int wIndex) {
		int descType = (wValue >>> 8) & 0xff;
		int descIndex = wValue & 0xff;
		int recipient = bmRequestType & 0x1f;
		if (recipient == 0x00) { // Device
			if (descType == USB_DT_DEVICE && descIndex == 0) return DEVICE_DESC;
			if (descType == USB_DT_CONFIG && descIndex == 0) return CONFIG_DESC;
			if (descType == USB_DT_STRING) return stringDescriptor(descIndex);
			return null; // STALL DEVICE_QUALIFIER (0x06), BOS (0x0F), etc.
		}
		if (recipient == 0x01) { // Interface
			if (descType == USB_DT_HID) {
				if (wIndex == 0) return OTP_HID_DESC;
				if (wIndex == 1) return FIDO_HID_DESC;
			} else if (descType == USB_DT_REPORT) {
				if (wIndex == 0) return OTP_REPORT_DESC;
				if (wIndex == 1) return FIDO_REPORT_DESC;
			}
		}
		return null;
	}

	private byte[] stringDescriptor(int index) {
		switch (index) {
			case 0:
				return new byte[]{4, USB_DT_STRING, 0x09, 0x04}; // en-US
			case 1:
				return encodeUsbString("Yubico");
			case 2:
				return encodeUsbString("YubiKey OTP+FIDO");
			case 3:
				return encodeUsbString(serialString);
			case 4:
				return encodeUsbString("YubiKey OTP");
			case 5:
				return encodeUsbString("YubiKey FIDO");
			default:
				return null; // STALL 0xEE MS OS descriptor and unknown strings
		}
	}

	private static byte[] encodeUsbString(String value) {
		byte[] utf16 = value.getBytes(StandardCharsets.UTF_16LE);
		int len = Math.min(254, 2 + utf16.length);
		byte[] desc = new byte[len];
		desc[0] = (byte) len;
		desc[1] = USB_DT_STRING;
		System.arraycopy(utf16, 0, desc, 2, len - 2);
		return desc;
	}

	private void handleOtpInSubmit(int seqnum, int transferLen) throws IOException {
		PendingInUrb evicted = null;
		synchronized (stateLock) {
			if (pendingOtpIn.size() >= MAX_PENDING_URBS) {
				evicted = pendingOtpIn.removeFirst();
			}
			pendingOtpIn.addLast(new PendingInUrb(seqnum, transferLen));
		}
		if (evicted != null) {
			sendReply(buildRetSubmit(evicted.seqnum, STATUS_ECONNRESET, 0, null, 0));
		}
	}

	private void handleFidoInSubmit(int seqnum, int transferLen) throws IOException {
		byte[] readyReport = null;
		PendingInUrb evicted = null;
		synchronized (stateLock) {
			if (!queuedFidoReports.isEmpty()) {
				readyReport = queuedFidoReports.removeFirst();
			} else {
				if (pendingFidoIn.size() >= MAX_PENDING_URBS) {
					evicted = pendingFidoIn.removeFirst();
				}
				pendingFidoIn.addLast(new PendingInUrb(seqnum, transferLen));
			}
		}
		if (evicted != null) {
			sendReply(buildRetSubmit(evicted.seqnum, STATUS_ECONNRESET, 0, null, 0));
		}
		if (readyReport != null) {
			int actual = Math.min(readyReport.length, Math.max(0, transferLen));
			try {
				sendReply(buildRetSubmit(seqnum, STATUS_OK, actual, readyReport, actual));
			} finally {
				Arrays.fill(readyReport, (byte) 0);
			}
		}
	}

	private void handleFidoOutSubmit(int seqnum, byte[] outData) throws IOException {
		int actual = outData == null ? 0 : outData.length;
		// Acknowledge the OUT URB immediately before dispatching CTAPHID processing so any
		// synchronous response packet on EP2 IN is sent strictly after OUT completion.
		sendReply(buildRetSubmit(seqnum, STATUS_OK, actual, null, 0));
		if (outData != null && outData.length > 0) {
			byte[] report = new byte[64];
			System.arraycopy(outData, 0, report, 0, Math.min(outData.length, 64));
			listener.onFidoOutReport(report);
		}
	}

	private boolean removePendingUrb(int targetSeqnum) {
		synchronized (stateLock) {
			if (removeFrom(pendingFidoIn, targetSeqnum)) return true;
			return removeFrom(pendingOtpIn, targetSeqnum);
		}
	}

	private static boolean removeFrom(Deque<PendingInUrb> queue, int targetSeqnum) {
		Iterator<PendingInUrb> it = queue.iterator();
		while (it.hasNext()) {
			if (it.next().seqnum == targetSeqnum) {
				it.remove();
				return true;
			}
		}
		return false;
	}

	private void sendReply(byte[] packet) throws IOException {
		synchronized (sendLock) {
			listener.onSendUsbIpReply(packet);
		}
	}

	private static byte[] buildRetSubmit(int seqnum, int status, int actualLength,
	                                     byte[] inData, int inDataLen) {
		int payloadLen = (inData != null && inDataLen > 0) ? inDataLen : 0;
		byte[] packet = new byte[HEADER_SIZE + payloadLen];
		writeIntBE(packet, 0, USBIP_RET_SUBMIT);
		writeIntBE(packet, 4, seqnum);
		// devid(8), direction(12), ep(16) are 0 in USBIP_RET_SUBMIT
		writeIntBE(packet, 20, status);
		writeIntBE(packet, 24, actualLength);
		if (payloadLen > 0) {
			System.arraycopy(inData, 0, packet, HEADER_SIZE, payloadLen);
		}
		return packet;
	}

	private static byte[] buildRetUnlink(int seqnum, int status) {
		byte[] packet = new byte[HEADER_SIZE];
		writeIntBE(packet, 0, USBIP_RET_UNLINK);
		writeIntBE(packet, 4, seqnum);
		writeIntBE(packet, 20, status);
		return packet;
	}

	private static byte[] buildConfigDescriptor() {
		ByteArrayOutputStream out = new ByteArrayOutputStream(66);
		// Configuration Descriptor (9 bytes)
		out.write(9);
		out.write(USB_DT_CONFIG);
		out.write(66); out.write(0); // wTotalLength = 66
		out.write(2);                // bNumInterfaces = 2
		out.write(1);                // bConfigurationValue = 1
		out.write(0);                // iConfiguration
		out.write(0x80);             // bmAttributes: Bus Powered
		out.write(15);               // bMaxPower = 30 mA

		// Interface 0: YubiKey OTP Boot Keyboard + 8-byte Feature Report
		out.write(9); out.write(0x04);
		out.write(0); out.write(0); out.write(1); // bInterfaceNumber=0, alt=0, 1 endpoint
		out.write(0x03); out.write(0x01); out.write(0x01); // HID, Boot, Keyboard
		out.write(4); // iInterface = "YubiKey OTP"
		out.write(OTP_HID_DESC, 0, OTP_HID_DESC.length);
		// EP1 IN (0x81), Interrupt, 8 bytes, interval 10ms
		out.write(7); out.write(0x05); out.write(0x81); out.write(0x03);
		out.write(8); out.write(0); out.write(10);

		// Interface 1: FIDO2 CTAPHID
		out.write(9); out.write(0x04);
		out.write(1); out.write(0); out.write(2); // bInterfaceNumber=1, alt=0, 2 endpoints
		out.write(0x03); out.write(0x00); out.write(0x00); // HID, None, None
		out.write(5); // iInterface = "YubiKey FIDO"
		out.write(FIDO_HID_DESC, 0, FIDO_HID_DESC.length);
		// EP2 IN (0x82), Interrupt, 64 bytes, interval 5ms
		out.write(7); out.write(0x05); out.write(0x82); out.write(0x03);
		out.write(64); out.write(0); out.write(5);
		// EP2 OUT (0x02), Interrupt, 64 bytes, interval 5ms
		out.write(7); out.write(0x05); out.write(0x02); out.write(0x03);
		out.write(64); out.write(0); out.write(5);

		return out.toByteArray();
	}

	private static void writeUsbIpDeviceInfo(ByteArrayOutputStream out) {
		writeFixedAscii(out, DEV_PATH, 256);
		writeFixedAscii(out, BUS_ID, 32);
		writeIntBE(out, 1); // busnum
		writeIntBE(out, 1); // devnum
		writeIntBE(out, USB_SPEED_FULL);
		writeShortBE(out, VID_YUBICO);
		writeShortBE(out, PID_YUBIKEY_OTP_FIDO);
		writeShortBE(out, BCD_DEVICE);
		out.write(0x00); // bDeviceClass
		out.write(0x00); // bDeviceSubClass
		out.write(0x00); // bDeviceProtocol
		out.write(0x01); // bConfigurationValue
		out.write(0x01); // bNumConfigurations
		out.write(0x02); // bNumInterfaces
	}

	private static void writeFixedAscii(ByteArrayOutputStream out, String value, int len) {
		byte[] raw = value.getBytes(StandardCharsets.US_ASCII);
		int copy = Math.min(raw.length, len - 1);
		out.write(raw, 0, copy);
		for (int i = copy; i < len; i++) out.write(0);
	}

	private static void writeShortBE(ByteArrayOutputStream out, int v) {
		out.write((v >>> 8) & 0xff);
		out.write(v & 0xff);
	}

	private static void writeIntBE(ByteArrayOutputStream out, int v) {
		out.write((v >>> 24) & 0xff);
		out.write((v >>> 16) & 0xff);
		out.write((v >>> 8) & 0xff);
		out.write(v & 0xff);
	}

	private static void writeIntBE(byte[] dst, int off, int v) {
		dst[off] = (byte) (v >>> 24);
		dst[off + 1] = (byte) (v >>> 16);
		dst[off + 2] = (byte) (v >>> 8);
		dst[off + 3] = (byte) v;
	}

	private static int readIntBE(byte[] src, int off) {
		return ((src[off] & 0xff) << 24)
				| ((src[off + 1] & 0xff) << 16)
				| ((src[off + 2] & 0xff) << 8)
				| (src[off + 3] & 0xff);
	}
}
