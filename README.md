# ykDroid

ykDroid is an Android app that provides an interface for integrating the challenge-response functionality
of YubiKeys into other apps. Both USB and NFC (YubiKey NEO required for NFC) are supported on compatible devices.

[<img src="https://play.google.com/intl/en_us/badges/images/generic/en-play-badge.png"
     alt="Get it on Google Play"
     height="80">](https://play.google.com/store/apps/details?id=net.pp3345.ykdroid)
[<img src="https://fdroid.gitlab.io/artwork/badge/get-it-on.png"
     alt="Get it on F-Droid"
     height="80">](https://f-droid.org/packages/net.pp3345.ykdroid/)

## New key setup, backup, and restore

The navigation menu contains **Home**, **Saved keys**, and **Storage**.
The layout follows Yubico Authenticator's compact credential list and grouped controls.
Opening ykDroid automatically shows the unlock screen when the app is locked or its session has
expired. A valid session is reused, so navigating or reopening within the chosen timeout does not
ask you to unlock again. Back or **Close app** on the entry unlock screen closes the app.
Home contains **Emulate YubiKey**, **Add key**, and **Saved keys**; access and backup controls
are in **Storage**. **Emulate YubiKey** opens a connection-method bottom sheet:

- **Scan QR code** opens the scanner for the computer's passkey sign-in request. Start sign-in
  on the computer and choose another phone or tablet to display its QR code. The connection uses Bluetooth and internet.
- **USB cable** opens **USB security key** on Android 13 and later. **Start USB emulation** requires
  root access and a compatible USB HID gadget kernel/configuration. Standard unrooted Android
  is not supported. Approve the root grant, keep ykDroid in the foreground, and connect the phone
  to the computer. **Stop** restores the previous USB configuration.

Physical USB YubiKey setup and challenge-response operations remain available through the
existing physical-key tools. NFC is hidden in the connection chooser.

**Home → Add key** opens a bottom sheet of ways to add or restore keys. **Saved keys → Add key**
opens the same sheet:

- **Scan QR code** opens the scanner for creating a website passkey. Start passkey creation
  on the computer first. The QR code establishes one connection; it is not a key backup.
- **USB cable** opens the same native USB security-key page used by **Emulate YubiKey**. Start
  USB emulation, then choose Add or Save security key on the computer.
- **Create challenge-response key** creates a saved key on this phone for compatible Android apps.
- **Restore backup** opens **Storage**, which contains the encrypted passkey and
  challenge-response backup import options.

Both sheets use the same layout. Drag a sheet downward from its header, or from its content
when scrolled to the top, to dismiss it. Close, Android Back, and tapping outside the sheet also dismiss it.

Existing physical YubiKey secrets cannot be read or copied into the phone. Physical-key setup
remains available from a saved challenge-response key's actions and uses a secret created or
restored in this app.

**Saved keys** lists website passkeys and saved HMAC/KeePass keys together,
with **Add key** beside the heading and a search field above the list. **Storage** contains
**Backup and restore** alongside app access controls. A backup file can be saved
locally or to a cloud document provider installed on the phone; this is not automatic cloud sync.
Passkey connection and physical-key tools are detail pages with Back navigation.
Saved keys and Storage have a visible Back arrow and retain a
separate navigation-menu button. Their Back arrow and Android Back return to Home.
Each website passkey is one credential stored by the phone, not a separate emulated USB device.
New credentials created through either QR or USB are **Backupable** and can be included in an
encrypted passkey export. An experimental build briefly created device-bound USB credentials;
those legacy records remain readable and deletable but cannot be exported.
Repeated registration can create multiple credentials for the same site. **Saved keys → ⋮ → Delete
passkey** removes the selected local credential after confirmation. Tapping a row opens its details.
Its public Key ID distinguishes
entries with the same website and account, and matches the ID shown in YubiWeb's Key details.
Deletion commits the encrypted vault before erasing the in-memory key, and aborts if the vault
session changes before commit. It does not alter exported backups or the website's account settings.
For a challenge-response key, choose **Saved keys → ⋮ → Delete key**, or choose **Delete key**
in the KeePass key's action menu. Confirm the named key and slot. This removes only that
local profile after saving the updated encrypted vault; physical YubiKeys and exported
backup files retain their copies. A failed save or expired session preserves the local key.
Passkey rows also show **Created** and **Last used** in the phone's local date/time format.
Last used records a successfully generated sign-in assertion, not confirmation that the website
accepted it. Browsing, unlocking, exporting, and validating imported keys do not count as use.
Legacy credentials show **Unknown** for missing history; new unused credentials show **Never**.
Dates are encrypted alongside the credentials. Backupable-key dates are included in exports;
device-bound credentials are excluded from exports. Importing an older copy
of the same key keeps the latest known use. The updated app reads legacy passkey backups;
backups written with date metadata require this version or a newer version of the app.
The default flow targets Windows Security's **iPhone, iPad, or Android device** passkey option.
KeePass is an optional third-party application, not the Windows built-in passkey UI. Physical-key
setup starts from a saved challenge-response key's **Set up a key** action. Its
**Use with KeePass** action shows
the KeePass instructions. HMAC backup actions are under **Storage → KeePass keys**.

Phone emulation supports browser passkeys over the QR/Bluetooth hybrid connection and native
USB on supported rooted devices. Saved HMAC keys use the existing Android challenge-response
intent. In a compatible Android KeePass app,
choose ykDroid, then **Use a saved key on this phone**. Unlock ykDroid, select the matching key,
and approve the system screen-lock prompt. The requesting package is shown before approval.
Only the response is returned to that app; the key secret stays in ykDroid. Each request expires
after two minutes, each screen-lock approval after one minute, and vault changes invalidate pending
approval. Saved profiles match the app's physical YubiKey variable-length HMAC mode (including its
64-byte truncation behavior). The original physical USB/NFC path remains available.
Desktop KeePass cannot currently use the phone as a USB/Bluetooth HMAC YubiKey. The website
QR and native USB paths implement FIDO passkeys, not a desktop KeePass challenge-response bridge.

On first opening, **Set up ykDroid** asks you to create a **Recovery password** of at least
6 characters. It protects both website passkeys and KeePass keys, and their exported backups.
Enable phone PIN or fingerprint for everyday access. The recovery password is the existing
master encryption password; this UI change does not change the encryption format.
Existing installations ask for the old vault passwords once during setup, authenticate both
stores, and retain their credentials unchanged.
The original store passwords are encrypted under the recovery password; only the recovery password
is needed for password-based unlocking. **Saved keys** contains the HMAC-SHA1 recovery profiles:

1. Open **Home → Add key → Create challenge-response key** and name it.
   **Physical key options** lets you
   select an empty OTP slot (slot 2 by default) and whether USB operations require a button touch. The app generates a random 20-byte
   secret. The shared vault is already unlocked, so no additional password is needed.
2. Open **Storage → KeePass keys → Export backup** and save the `.ykb` file somewhere you can access if this
   phone is lost. A successful export enables **Set up a key**. Adding a profile requires a fresh export.
3. Choose **Set up a key**, connect an OTP-capable YubiKey over USB or hold an NFC key against
   the phone. The app programs only an empty slot and verifies 63-byte and 32-byte HMAC
   challenges. Touch-required USB keys may flash twice during verification. When another app
   requests a challenge-response operation, select this profile's configured slot.
4. On another phone, choose **Storage → KeePass keys → Restore backup**, select the file, and enter its backup password.
   Select the restored profile and set up an empty slot on a replacement key. **Verify a key**
   checks an existing copy without changing its credential.

The backup includes all saved profile names, slot numbers, USB touch settings, creation times, and
HMAC secrets. Variable-length challenge mode is always enabled, supporting messages of 1–63 bytes
without truncation. YubiKey firmware truncates full 64-byte messages in this mode.
Import replaces this phone's local
profiles after authenticating the file; export existing profiles before importing if you need to retain them.
Physical keys are never changed by importing a file.

The local vault and exports use the same portable AES-256-GCM format, with a random salt and nonce,
authenticated version/KDF headers, and PBKDF2-HMAC-SHA1 at 1,400,000 iterations for Android 5+
compatibility. The encrypted local vault is stored in Android's no-backup directory. Decrypted
profiles and passwords in the unlocked session live only in memory, lock after the selected inactivity timeout, and are never
sent in activity intents or saved screen state. Password fields are cleared on leaving the screen.
With optional phone unlock, the recovery password and derived keys also have a device-local encrypted
copy protected by an authentication-required Android Keystore key (see below). New exports use the recovery password;
restoring an older export still requires the password originally used to encrypt that file.

Retain the exported file and its password independently of this phone. Anyone who decrypts the
file can reproduce the profile's HMAC responses. Existing physical-key secrets cannot be exported;
these backups cover secrets generated during this setup workflow. FIDO credentials, passkeys,
OATH accounts, and PIV/OpenPGP keys are outside this backup format. FIDO-only Security Key models
do not have OTP slots. If programming is interrupted, retain the saved profile and verify the key
before attempting setup again: the slot write may already have succeeded.

## Android 13 passkeys and computer connections

**Home → Emulate YubiKey → Scan QR code** opens the scanner for computer sign-in on Android 13
and later. For website passkey creation, choose **Home → Add key → Scan QR code**.
Both options use the same QR/Bluetooth connection. This is a standalone FIDO2 authenticator
for Android 13 and later; it does not use Android 14's credential-provider API. HMAC recovery
profiles and passkeys share one recovery password and unlock session, with separate backup formats.

**Home → Emulate YubiKey → USB cable** or **Home → Add key → USB cable** opens the native
USB security-key flow on Android 13 and
later. It requires root and a compatible kernel with ConfigFS HID gadget support. The current
backend accepts only the verified `g1/b.1` composite ADB layout; root alone does not make every
phone compatible. A read-only preflight on the Mi 9 running Android 13 with Magisk 29 confirmed
`CONFIGFS_F_HID=y`. On 2026-11-10, Windows 11 recognized this phone as HID-compliant FIDO,
USB registration and browser-verified sign-in succeeded with YubiWeb, and Stop restored the
original USB identity and ADB connection.

To use it, unlock ykDroid, open **USB security key**, and choose **Start USB emulation**.
Approve the normal root-manager grant when asked, keep the app in the foreground, and connect
the phone to the computer over USB. In the computer's passkey dialog, choose a security key.
For YubiWeb, select **Connection → USB security key** before **Save test key** or **Test sign-in**.
YubiWeb remembers that choice after it is selected once.
Check the website and account on the phone and approve each remote passkey request with fresh
Android screen-lock authentication. Choose **Stop** to restore the previous USB configuration.
This device-mode flow is separate from attaching a physical USB YubiKey to the phone's host tools.

New passkeys created during USB emulation use the same portable encrypted credential format as
QR-created passkeys. Registration uses none attestation and marks the credential backup-eligible.
The app retains read/delete support for device-bound records created by an earlier experimental
build, but it no longer creates them.

The local USB prototype temporarily uses Linux's composite-gadget identity `1d6b:0104`, so
Windows can load the HID interface instead of applying the phone's whole-device ADB driver.
The watchdog restores the original IDs when emulation ends. The ADB function remains in the
configuration, but its Windows driver may be unavailable until Stop restores the original identity.
A distributed release needs its own allocated USB identity. The app reports that emulation has
started separately from receiving an actual request from the computer.

Password unlock first authenticates the recovery password, then opens the two stores concurrently.
The password derivation work factor and existing vault/backup formats are unchanged.
Six-character passwords are accepted; longer passwords provide stronger protection against
offline guessing of encrypted files. An existing vault still requires its existing password.

To change it, open **Storage → Recovery password**, enter the current recovery password,
then enter and confirm a new password of at least six characters. The change locks the vault;
unlock with the new password afterward. Credential files are preserved. Existing exported
backups keep their original password, so export new backups to use the new password for them.

On Android 11 or later, enable **Use phone PIN or fingerprint** during setup or password unlock,
or open **Storage → Phone PIN or fingerprint**. Authenticate with the recovery password once,
then approve Android's own screen-lock prompt. Subsequent unlocks use the phone's existing PIN,
pattern, password, or strong fingerprint;
ykDroid never receives the screen-lock credential. **Use recovery password instead** remains available.
There is no separate app PIN and no change to Android's PIN-length policy.

Phone unlock stores an AES-256-GCM envelope in the app's no-backup directory. Its Android Keystore
key requires device-credential or strong-biometric authentication with a 60-second cryptographic
validity window. The UI always requests fresh system authentication when opening a locked vault;
the chosen app inactivity timeout is separate. The envelope contains derived keys and the recovery
password needed for portable exports. Cached keys avoid repeated PBKDF2, but every vault file still
passes AES-GCM authentication. New salts after profile changes or recovery are derived once and
cached again. Master-file fingerprint binding rejects old device envelopes after a password change.
Enable phone unlock again after changing the recovery password or resetting the phone's screen lock.
Removing the screen lock, losing the Keystore key, reinstalling, or moving to a new phone requires
the recovery password/backup password. Device-unlock data is never included in portable exports.
When phone unlock is enabled, tapping **Storage → Phone PIN or fingerprint** turns it off and
removes its Keystore key and encrypted envelope.

1. Configure a phone screen lock (PIN, password, or pattern). Open ykDroid and complete
   the setup or entry unlock screen before scanning.
2. On a website in a supported Windows or macOS browser, start creating or using a passkey.
   Choose another phone or tablet in the browser/system dialog to display its FIDO QR code.
3. For sign-in, choose **Home → Emulate YubiKey → Scan QR code** in ykDroid. For creation,
   choose **Home → Add key → Scan QR code**. Grant camera and Bluetooth permissions, and
   keep Bluetooth and internet enabled on both devices. **Advanced** → **Enter QR contents** in the passkey connection menu is a fallback
   for a decoded `FIDO:/` URI. Connection secrets are not saved.
4. Check the website and account shown on the phone, then confirm the operation using the
   Android screen-lock dialog. Each registration/sign-in requires fresh system confirmation.
5. For new QR- or USB-created credentials, open **Storage → Website passkeys → Export backup** and save an encrypted `.ykp` passkey backup. To restore a backup, set up
   and unlock ykDroid on another Android phone, then choose **Storage → Website passkeys → Restore backup** and import the file with its backup
   password. Import merges credentials and preserves their IDs and private keys.

The app implements ES256/P-256 creation and assertions, resident and allow-list credentials,
none attestation for portable QR and USB credentials,
canonical CBOR, QR decimal decoding, authenticated BLE proximity advertisements,
and the caBLE v2 Noise handshake and encrypted WebSocket framing. It stores encrypted private
keys in Android's no-backup directory, keeps unlocked keys only in memory, stops QR connections when
leaving the screen (allowing bounded camera/file-picker/system-authentication transitions), and
expires every QR connection after three minutes. The QR transport requires BLE advertising.

**Storage → Auto-lock** offers 1 minute, 5 minutes, 15 minutes, or 1 hour of inactivity,
with 1 hour as the default. Touching the app resets the idle timer; background time and
device sleep count toward expiry. Navigating or leaving a screen does not discard its
unlocked state. Both stores lock together on expiry or **Storage → Lock app now**, and
ykDroid shows its entry unlock screen before you can use the app again.
The duration preference and optional encrypted phone-unlock envelope persist; a process restart
always requires unlocking again, using the phone screen lock or recovery password.
Phone screen-lock approval still occurs for every passkey registration or sign-in and
is separate from the recovery password. Export uses the current recovery password without another
prompt; import asks for the password that encrypted the selected backup file.

If a damaged store prevents unlocking, choose **Restore from backup** on the entry unlock screen.
Select Passkeys (`.ykp`) or Key profiles (`.ykb`), choose its backup, and enter the current
recovery password plus that backup's password. Recovery replaces only the selected type,
including any newer items, and leaves the other store unchanged. It works while both stores
are locked or damaged; restore each separately if needed, then return to unlock.
The master-password file must still be readable and authenticatable. Normal passkey import
continues to merge credentials; this recovery action explicitly replaces the selected data.

The default relay ID **0** uses Google's publicly reachable `cable.ua5v.com` endpoint as an
**experimental** transport. Its anonymous initial WebSocket upgrade was checked; the endpoint
is undocumented, has no service guarantee, and may reject third-party clients or change.
Cryptographic vectors and simulated browser sessions are tested. A physical Mi 9 on Android 13
completed registration and a browser-verified sign-in through the Windows 11 QR flow on 2026-10-08. The browser demo now
requests its exact registered credential when signing in, so older test keys on the phone
cannot be selected instead. The phone keeps a completed operation visible separately from
later connection messages and offers **Scan next QR code** for the next request.
macOS interoperability remains untested. This does not provide hardware
YubiKey attestation, existing physical-key credential extraction, or an iOS app.

The [yubiweb subproject](yubiweb/README.md) includes a Cloudflare Pages browser demonstration
for `https://yubiweb.j0p.net`, with local ES256 assertion verification, and a separate Cloudflare
Worker/Durable Object relay. That hostname works as the demonstration website's relying party.
Native FIDO hybrid browsers derive relay addresses from a 16-bit domain ID, so an arbitrary
`workers.dev` or `yubiweb.j0p.net` hostname cannot substitute for the mapped relay address.
For independent hosting, deploy the Worker at the exact derived domain and configure its ID
in **Relay settings**. See the subproject for builds, Pages settings, and domain derivation.

## Integration
ykDroid provides an [Intent](https://developer.android.com/reference/android/content/Intent.html) called
`net.pp3345.ykdroid.intent.action.CHALLENGE_RESPONSE`, which accepts an extra `byte[] challenge` and returns an extra
`byte[] response`. Optionally, an extra `String purpose` may be passed additionally in the intent to identify the purpose
of the challenge. ykDroid will use this identifier to remember and pre-select the slot used for each purpose.

Challenges must contain 1 to 64 bytes. The selected slot must already be configured for HMAC-SHA1
challenge-response. For challenges shorter than 64 bytes, configure the slot for variable-length
challenges (`HMAC_LT64`). ykDroid pads these challenges without discarding trailing zero bytes and
returns exactly 20 response bytes.
Recovery profiles created by this app use variable-length mode: send 1–63 bytes when you need
the HMAC of the complete message. Firmware treats the final byte of a full 64-byte message as padding in this mode.

Upon invocation, ykDroid will automatically detect which connection methods (USB and/or NFC) are available and show a dialog
overlay with instructions to the user.

Example code:
```java
private static final int CHALLENGE_RESPONSE_REQUEST_CODE = 12345;

private void startChallengeResponse(final byte[] challenge) {
    final Intent intent = new Intent("net.pp3345.ykdroid.intent.action.CHALLENGE_RESPONSE");
    intent.putExtra("challenge", challenge);
    intent.putExtra("purpose", "some-unique-purpose-identifier"); // optional

    startActivityForResult(intent, CHALLENGE_RESPONSE_REQUEST_CODE);
}

public void onActivityResult(final int requestCode, final int resultCode, final Intent data) {
    if(requestCode == CHALLENGE_RESPONSE_REQUEST_CODE && resultCode == RESULT_OK) {
        final byte[] response = data.getByteArrayExtra("response");
        // ...
    }
}
```

## Apps that integrate ykDroid
* [Keepass2Android](https://play.google.com/store/apps/details?id=keepass2android.keepass2android) - Password manager
  app compatible with KeePass
* [ykpass](https://github.com/noliran/ykpass) - Password app that derives passwords directly from the YubiKey's response value

## Contributing
PRs welcome! I am open for adding more YubiKey functionality, but bugfixes and additional translations are also very
appreciated :-)

## Building

Use JDK 17 and an Android SDK with Platform 33 and Build-Tools 30.0.3 installed. Set `JAVA_HOME`
to the JDK and `ANDROID_HOME` to the SDK, or set `sdk.dir` in an untracked `local.properties` file.

```sh
./gradlew testDebugUnitTest lintDebug assembleDebug
```

On Windows, use `gradlew.bat`. The debug APK is written to
`app/build/outputs/apk/debug/app-debug.apk`. Unit tests simulate USB and NFC connections;
testing with a configured physical YubiKey is still needed to verify device interoperability.

## Bugs & issues
Please use the GitHub issue tracker for reporting bugs and feature requests.

## Notice
Yubico and YubiKey are registered trademarks of Yubico. Google Play and the Google Play logo are trademarks of Google LLC.
