package net.pp3345.ykdroid.wireless;

import net.pp3345.ykdroid.fido.CtapAuthenticator;
import net.pp3345.ykdroid.fido.PasskeyVault;
import net.pp3345.ykdroid.fido.usb.CtapHidTransport;
import net.pp3345.ykdroid.yubikey.YubiOtpEmulator;

import org.junit.Test;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.Assert.*;

public final class UsbIpYubiKeyDeviceTest {

	@Test
	public void devListAndImportRepliesMatchUsbIpWireSpec() {
		byte[] devList = UsbIpYubiKeyDevice.buildDevListReply();
		assertEquals(12 + 312 + 8, devList.length);
		ByteBuffer bb = ByteBuffer.wrap(devList).order(ByteOrder.BIG_ENDIAN);
		assertEquals(0x0111, bb.getShort(0) & 0xffff);
		assertEquals(0x0005, bb.getShort(2) & 0xffff);
		assertEquals(0, bb.getInt(4));
		assertEquals(1, bb.getInt(8));
		assertEquals(UsbIpYubiKeyDevice.VID_YUBICO, bb.getShort(12 + 256 + 32 + 12) & 0xffff);
		assertEquals(UsbIpYubiKeyDevice.PID_YUBIKEY_OTP_FIDO, bb.getShort(12 + 256 + 32 + 14) & 0xffff);
		assertEquals(2, devList[12 + 311] & 0xff); // 2 interfaces

		byte[] imp = UsbIpYubiKeyDevice.buildImportReply(true);
		assertEquals(8 + 312, imp.length);
		ByteBuffer ib = ByteBuffer.wrap(imp).order(ByteOrder.BIG_ENDIAN);
		assertEquals(0x0111, ib.getShort(0) & 0xffff);
		assertEquals(0x0003, ib.getShort(2) & 0xffff);
		assertEquals(0, ib.getInt(4));
	}

	@Test
	public void enumeratesDescriptorsAndAnswersOtpFeatureReport() throws Exception {
		byte[] secret = new byte[20];
		Arrays.fill(secret, (byte) 0x42);
		YubiOtpEmulator otp = new YubiOtpEmulator(new YubiOtpEmulator.SlotProvider() {
			@Override public boolean isConfigured(int slot) { return slot == 2; }
			@Override public byte[] computeHmac(int slot, byte[] challenge) throws IOException {
				try {
					javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA1");
					mac.init(new javax.crypto.spec.SecretKeySpec(secret, "HmacSHA1"));
					return mac.doFinal(challenge);
				} catch (Exception e) {
					throw new IOException(e);
				}
			}
		});

		List<byte[]> replies = new ArrayList<>();
		UsbIpYubiKeyDevice dev = new UsbIpYubiKeyDevice(new UsbIpYubiKeyDevice.Listener() {
			@Override public void onSendUsbIpReply(byte[] packet) { replies.add(packet); }
			@Override public void onFidoOutReport(byte[] report) { }
			@Override public void onOtpSetReport(byte[] report) { otp.setFeatureReport(report); }
			@Override public byte[] onOtpGetReport() { return otp.getFeatureReport(); }
		});

		// GET_DESCRIPTOR (DEVICE)
		dev.handleUrb(controlIn(1, 0x80, 0x06, 0x0100, 0, 18));
		assertEquals(1, replies.size());
		byte[] devResp = replies.remove(0);
		assertEquals(48 + 18, devResp.length);
		assertEquals(0, readIntBE(devResp, 20)); // status OK
		assertEquals(18, readIntBE(devResp, 24));
		assertEquals(0x50, devResp[48 + 8] & 0xff);
		assertEquals(0x10, devResp[48 + 9] & 0xff);
		assertEquals(0x03, devResp[48 + 10] & 0xff);
		assertEquals(0x04, devResp[48 + 11] & 0xff);

		// GET_DESCRIPTOR (CONFIGURATION)
		dev.handleUrb(controlIn(2, 0x80, 0x06, 0x0200, 0, 255));
		byte[] cfgResp = replies.remove(0);
		assertEquals(0, readIntBE(cfgResp, 20));
		assertEquals(66, readIntBE(cfgResp, 24));

		// GET_DESCRIPTOR (STRING 2 = "YubiKey OTP+FIDO")
		dev.handleUrb(controlIn(3, 0x80, 0x06, 0x0302, 0x0409, 255));
		byte[] strResp = replies.remove(0);
		int strLen = readIntBE(strResp, 24);
		String product = new String(strResp, 48 + 2, strLen - 2, StandardCharsets.UTF_16LE);
		assertEquals("YubiKey OTP+FIDO", product);

		// GET_DESCRIPTOR (REPORT for Interface 1 = FIDO2 0xF1D0)
		dev.handleUrb(controlIn(4, 0x81, 0x06, 0x2200, 1, 255));
		byte[] fidoDesc = replies.remove(0);
		assertEquals(0, readIntBE(fidoDesc, 20));
		assertEquals(34, readIntBE(fidoDesc, 24));
		assertEquals((byte) 0x06, fidoDesc[48]);
		assertEquals((byte) 0xd0, fidoDesc[49]);
		assertEquals((byte) 0xf1, fidoDesc[50]);

		// HID_GET_REPORT (Feature Report on Interface 0 = YubiKey OTP status 5.4.3)
		dev.handleUrb(controlIn(5, 0xA1, 0x01, 0x0300, 0, 8));
		byte[] statusResp = replies.remove(0);
		assertEquals(0, readIntBE(statusResp, 20));
		assertEquals(8, readIntBE(statusResp, 24));
		assertEquals(5, statusResp[48 + 1] & 0xff);
		assertEquals(4, statusResp[48 + 2] & 0xff);
		assertEquals(3, statusResp[48 + 3] & 0xff);
		assertEquals(0x02, statusResp[48 + 5] & 0x02); // slot 2 configured
	}

	@Test
	public void routesCtapHidInitAndUnlinkOverInterruptEndpoints() throws Exception {
		File tempDir = Files.createTempDirectory("usbip-fido-test").toFile();
		tempDir.deleteOnExit();
		PasskeyVault vault = new PasskeyVault(tempDir);
		CtapAuthenticator authenticator = new CtapAuthenticator(vault, null, Collections.singletonList("usb"));

		List<byte[]> replies = new ArrayList<>();
		AtomicReference<UsbIpYubiKeyDevice> devRef = new AtomicReference<>();
		CtapHidTransport transport = new CtapHidTransport(new CtapHidTransport.Listener() {
			@Override public void onReport(byte[] report) throws IOException {
				devRef.get().sendFidoInReport(report);
			}
			@Override public void onRequest(CtapHidTransport.Transaction tx, byte[] command) {
				byte[] response = authenticator.handle(command, null);
				try {
					// Not called for INIT; handled below if needed
				} finally {
					Arrays.fill(response, (byte) 0);
				}
			}
			@Override public void onCancelled(CtapHidTransport.Transaction tx) { }
			@Override public void onSessionReset() { }
		});
		UsbIpYubiKeyDevice dev = new UsbIpYubiKeyDevice(new UsbIpYubiKeyDevice.Listener() {
			@Override public void onSendUsbIpReply(byte[] packet) { replies.add(packet); }
			@Override public void onFidoOutReport(byte[] report) {
				try { transport.receive(report, 1000L); }
				catch (IOException e) { throw new RuntimeException(e); }
			}
			@Override public void onOtpSetReport(byte[] report) { }
			@Override public byte[] onOtpGetReport() { return new byte[8]; }
		});
		devRef.set(dev);

		// 1. Host queues an Interrupt IN URB on EP2 (seqnum=10) and EP1 (seqnum=11)
		dev.handleUrb(interruptIn(10, 2, 64));
		dev.handleUrb(interruptIn(11, 1, 8));
		assertEquals(0, replies.size());

		// 2. Host sends CTAPHID_INIT on EP2 OUT (seqnum=12)
		byte[] initReport = new byte[64];
		initReport[0] = (byte) 0xff; initReport[1] = (byte) 0xff;
		initReport[2] = (byte) 0xff; initReport[3] = (byte) 0xff;
		initReport[4] = (byte) (0x80 | 0x06); // CTAPHID_INIT
		initReport[6] = 8; // BCNTL = 8 nonce bytes
		for (int i = 0; i < 8; i++) initReport[7 + i] = (byte) (0xA0 + i);
		dev.handleUrb(interruptOut(12, 2, initReport));

		// Expect 2 replies: OUT ack (seqnum=12, 48 bytes) then IN INIT response (seqnum=10, 48+64 bytes)
		assertEquals(2, replies.size());
		assertEquals(12, readIntBE(replies.get(0), 4));
		assertEquals(48, replies.get(0).length);
		assertEquals(64, readIntBE(replies.get(0), 24));

		byte[] inResp = replies.get(1);
		assertEquals(10, readIntBE(inResp, 4));
		assertEquals(48 + 64, inResp.length);
		assertEquals((byte) (0x80 | 0x06), inResp[48 + 4]); // INIT response
		for (int i = 0; i < 8; i++) {
			assertEquals((byte) (0xA0 + i), inResp[48 + 7 + i]); // echoed nonce
		}
		assertEquals(5, inResp[48 + 20] & 0xff); // firmware major 5

		// 3. Host unlinks pending EP1 OTP IN URB (seqnum=11)
		replies.clear();
		dev.handleUrb(unlinkCmd(13, 11));
		assertEquals(1, replies.size());
		assertEquals(UsbIpYubiKeyDevice.USBIP_RET_UNLINK, readIntBE(replies.get(0), 0));
		assertEquals(13, readIntBE(replies.get(0), 4));
		assertEquals(UsbIpYubiKeyDevice.STATUS_ECONNRESET, readIntBE(replies.get(0), 20));
	}

	private static byte[] controlIn(int seq, int bmRequestType, int bRequest, int wValue, int wIndex, int wLength) {
		byte[] p = new byte[48];
		writeIntBE(p, 0, UsbIpYubiKeyDevice.USBIP_CMD_SUBMIT);
		writeIntBE(p, 4, seq);
		writeIntBE(p, 8, 0x00010001);
		writeIntBE(p, 12, UsbIpYubiKeyDevice.USBIP_DIR_IN);
		writeIntBE(p, 16, 0);
		writeIntBE(p, 24, wLength);
		p[40] = (byte) bmRequestType;
		p[41] = (byte) bRequest;
		p[42] = (byte) (wValue & 0xff);
		p[43] = (byte) (wValue >>> 8);
		p[44] = (byte) (wIndex & 0xff);
		p[45] = (byte) (wIndex >>> 8);
		p[46] = (byte) (wLength & 0xff);
		p[47] = (byte) (wLength >>> 8);
		return p;
	}

	private static byte[] interruptIn(int seq, int ep, int len) {
		byte[] p = new byte[48];
		writeIntBE(p, 0, UsbIpYubiKeyDevice.USBIP_CMD_SUBMIT);
		writeIntBE(p, 4, seq);
		writeIntBE(p, 8, 0x00010001);
		writeIntBE(p, 12, UsbIpYubiKeyDevice.USBIP_DIR_IN);
		writeIntBE(p, 16, ep);
		writeIntBE(p, 24, len);
		return p;
	}

	private static byte[] interruptOut(int seq, int ep, byte[] data) {
		byte[] p = new byte[48 + data.length];
		writeIntBE(p, 0, UsbIpYubiKeyDevice.USBIP_CMD_SUBMIT);
		writeIntBE(p, 4, seq);
		writeIntBE(p, 8, 0x00010001);
		writeIntBE(p, 12, UsbIpYubiKeyDevice.USBIP_DIR_OUT);
		writeIntBE(p, 16, ep);
		writeIntBE(p, 24, data.length);
		System.arraycopy(data, 0, p, 48, data.length);
		return p;
	}

	private static byte[] unlinkCmd(int seq, int targetSeq) {
		byte[] p = new byte[48];
		writeIntBE(p, 0, UsbIpYubiKeyDevice.USBIP_CMD_UNLINK);
		writeIntBE(p, 4, seq);
		writeIntBE(p, 8, 0x00010001);
		writeIntBE(p, 20, targetSeq);
		return p;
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
