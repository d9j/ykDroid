package net.pp3345.ykdroid;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.text.InputType;
import android.view.View;
import android.view.WindowManager;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.Spinner;
import android.widget.ScrollView;
import android.widget.TextView;

import net.pp3345.ykdroid.backup.BackupCodec;
import net.pp3345.ykdroid.backup.HmacProfile;
import net.pp3345.ykdroid.backup.KeyVaultStore;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/** Launcher for portable, password-encrypted recovery profiles. */
public final class KeyManagerActivity extends Activity implements YkDroidApplication.LockListener {
	private static final int EXPORT = 1;
	private static final int IMPORT = 2;
	private final ExecutorService executor = Executors.newSingleThreadExecutor();
	private KeyVaultStore store;
	private TextView status;
	private LinearLayout profiles;
	private ProgressBar progress;
	private Button unlock;
	private Button create;
	private Button export;
	private Button importBackup;
	private Button lock;
	private boolean busy;
	private volatile boolean alive = true;
	private AlertDialog activeForm;
	private EditText search;
	private String pendingAction, pendingProfile;
	private boolean actionUnlockRequested;
	private volatile boolean resumed;
	private volatile long deleteRequest;

	private interface Work { void run() throws Exception; }

	@Override protected void onCreate(Bundle state) {
		super.onCreate(state);
		pendingAction=getIntent().getStringExtra(VaultUi.ACTION); getIntent().removeExtra(VaultUi.ACTION);
		pendingProfile=getIntent().getStringExtra(VaultUi.PROFILE); getIntent().removeExtra(VaultUi.PROFILE);
		getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
		View content = getLayoutInflater().inflate(R.layout.activity_key_manager, new LinearLayout(this), false);
		VaultUi.attach(this, content, getString(R.string.nav_profiles), -1, this::showMenu);
		VaultUi.app(this).listen(this);
		store = new KeyVaultStore(getApplicationContext());
		status = findViewById(R.id.vaultStatus);
		profiles = findViewById(R.id.profileList);
		progress = findViewById(R.id.vaultProgress);
		unlock = findViewById(R.id.unlockVault);
		create = findViewById(R.id.createProfile);
		export = findViewById(R.id.exportBackup);
		importBackup = findViewById(R.id.importBackup);
		lock = findViewById(R.id.lockVault);
		search = findViewById(R.id.profileSearch);
		VaultUi.search(search, this::render);
		unlock.setOnClickListener(view -> promptUnlock());
		create.setOnClickListener(view -> promptCreate());
		export.setOnClickListener(view -> chooseExport());
		importBackup.setOnClickListener(view -> chooseImport());
        lock.setOnClickListener(view -> VaultUi.app(this).lockVaults());
	}

	@Override protected void onResume() {
		super.onResume(); resumed=true;
		if (store != null && !busy) render();
		getWindow().getDecorView().post(this::runPendingAction);
	}
	private void runPendingAction() {
		if(!alive || !resumed || busy || (pendingAction==null && pendingProfile==null)) return;
		if(!VaultUi.app(this).vaultOpen()) {
			if(actionUnlockRequested) { pendingAction=null; pendingProfile=null; actionUnlockRequested=false; return; }
			actionUnlockRequested=true; promptUnlock(); return;
		}
		String action=pendingAction, id=pendingProfile; pendingAction=null; pendingProfile=null; actionUnlockRequested=false;
		if(VaultUi.CREATE.equals(action)) promptCreate();
		else if(VaultUi.EXPORT.equals(action)) chooseExport();
		else if(VaultUi.IMPORT.equals(action)) chooseImport();
		else if(id!=null) {
			for(HmacProfile profile:VaultSession.profiles()) if(profile.getId().equals(id)) {
				boolean exported=false;
				try { exported=BackupExportState.wasExported(this,store.readEncrypted()); } catch(IOException ignored) { }
				showProfileActions(profile,exported); break;
			}
		}
	}
	@Override public void onUserInteraction() { super.onUserInteraction(); VaultUi.app(this).userActivity(); }
	@Override public void onVaultLocked() {
		deleteRequest++;
		if (activeForm != null) { activeForm.dismiss(); activeForm = null; }
		if (store != null) render();
	}
	private void showMenu() {
		if (busy) return;
		new AlertDialog.Builder(this).setTitle(R.string.vault_menu)
			.setItems(new String[]{getString(R.string.create_profile),getString(R.string.vault_backups),getString(R.string.vault_timeout_title),getString(R.string.lock_backups)},(dialog,index)->{
				if(index==0) promptCreate();
				else if(index==1) new AlertDialog.Builder(this).setTitle(R.string.vault_backups)
					.setItems(new String[]{getString(R.string.export_backup),getString(R.string.import_backup)},(d,action)->{
						if(action==1) chooseImport(); else if(VaultSession.isUnlocked()) chooseExport(); else promptUnlock();
					}).show();
				else if(index==2) VaultUi.chooseTimeout(this,this::render);
				else VaultUi.app(this).lockVaults();
			}).show();
	}

	private void render() {
		final boolean unlocked = VaultUi.app(this).vaultOpen() && VaultSession.isUnlocked();
		final boolean exists = VaultUi.app(this).hasSharedVault();
		search.setVisibility(unlocked ? View.VISIBLE : View.GONE);
		unlock.setVisibility(exists && !unlocked ? View.VISIBLE : View.GONE);
		create.setVisibility(!exists || unlocked ? View.VISIBLE : View.GONE);
		create.setText(exists ? R.string.create_profile : R.string.shared_setup_button);
		export.setVisibility(exists && unlocked ? View.VISIBLE : View.GONE);
		lock.setVisibility(unlocked ? View.VISIBLE : View.GONE);
		status.setText(unlocked ? R.string.vault_unlocked : exists ? R.string.shared_locked_help : R.string.shared_password_help);
		if (unlocked) status.setText(getString(R.string.vault_open_status,VaultUi.timeoutLabel(this)));
		profiles.removeAllViews();
		if (unlocked) {
			boolean exported = false;
			try { exported = BackupExportState.wasExported(this, store.readEncrypted()); }
			catch (IOException e) { status.setText(R.string.vault_read_failed); }
			if (!exported && !VaultSession.profiles().isEmpty()) status.setText(R.string.vault_export_first);
			String query = search.getText().toString().trim().toLowerCase(Locale.ROOT);
			for (HmacProfile profile : VaultSession.profiles()) {
				if (profile.getLabel().toLowerCase(Locale.ROOT).contains(query)) addProfile(profile, exported);
			}
			if (profiles.getChildCount() == 0) profiles.addView(VaultUi.text(this,getString(VaultSession.profiles().isEmpty()?R.string.saved_empty:R.string.vault_no_matches),16));
		}
		setBusy(busy);
	}

	private void addProfile(final HmacProfile profile, boolean exported) {
		final LinearLayout card = new LinearLayout(this);
		card.setOrientation(LinearLayout.VERTICAL);
		card.setPadding(dp(18), dp(16), dp(18), dp(16));
		card.setBackgroundResource(R.drawable.profile_card);
		final LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
		params.bottomMargin = dp(12);
		profiles.addView(card, params);
		final TextView name = new TextView(this);
		name.setText(profile.getLabel());
		name.setTextAppearance(this, android.R.style.TextAppearance_Material_Title);
		card.addView(name);
		final TextView details = new TextView(this);
		details.setText(getString(R.string.profile_details, profile.getSlot(), getString(profile.isTouchRequired() ? R.string.touch_on : R.string.touch_off)));
		details.setPadding(0, dp(8), 0, dp(8));
		card.addView(details);
		TextView hint = VaultUi.text(this,getString(R.string.profile_open_hint),13); card.addView(hint);
		card.setContentDescription(profile.getLabel()+". "+getString(R.string.profile_open_hint));
		card.setOnClickListener(view -> showProfileActions(profile,exported));
	}
	private void showProfileActions(HmacProfile profile,boolean exported) {
			if (busy || !resumed || !VaultUi.app(this).vaultOpen() || !VaultSession.isUnlocked()) return;
			activeForm=new AlertDialog.Builder(this).setTitle(profile.getLabel())
				.setItems(new String[]{getString(R.string.saved_use_hmac),getString(R.string.configure_key),getString(R.string.verify_key),getString(R.string.hmac_delete)},(dialog,index)->{
					if(index==0) {
						activeForm=new AlertDialog.Builder(this).setTitle(R.string.home_keepass_title).setMessage(R.string.home_keepass_steps)
							.setPositiveButton(android.R.string.ok,null).create();
						secure(activeForm); activeForm.show();
					} else if(index==1 && !exported) {
						activeForm=new AlertDialog.Builder(this).setMessage(R.string.profile_backup_required).setNegativeButton(android.R.string.cancel,null)
							.setPositiveButton(R.string.export_backup,(d,which)->chooseExport()).create();
						secure(activeForm); activeForm.show();
					} else if(index==3) {
						confirmDelete(profile);
					} else openOperation(profile.getId(),index==2);
				}).setNegativeButton(android.R.string.cancel,null).create();
			secure(activeForm); activeForm.show();
	}

	private void confirmDelete(HmacProfile profile) {
		final YkDroidApplication app=VaultUi.app(this);
		if(busy || !alive || !resumed || !app.vaultOpen() || !VaultSession.isUnlocked()) return;
		final long expectedAppSession=app.sessionGeneration();
		final long expectedVaultSession=VaultSession.generation();
		activeForm=new AlertDialog.Builder(this).setTitle(R.string.hmac_delete_title)
			.setMessage(getString(R.string.hmac_delete_confirm,profile.getLabel(),profile.getSlot()))
			.setNegativeButton(android.R.string.cancel,null)
			.setPositiveButton(R.string.hmac_delete,(dialog,which)->deleteProfile(profile.getId(),expectedAppSession,expectedVaultSession))
			.create();
		secure(activeForm); activeForm.show();
	}

	private void checkDeleteSession(long expectedAppSession,long expectedVaultSession,long request) throws IOException {
		final YkDroidApplication app=VaultUi.app(this);
		if(!alive || !resumed || request!=deleteRequest || !app.vaultOpen()
				|| app.sessionGeneration()!=expectedAppSession || !VaultSession.isUnlocked()
				|| VaultSession.generation()!=expectedVaultSession)
			throw new IOException("The session changed before the key could be deleted.");
	}

	private void deleteProfile(String profileId,long expectedAppSession,long expectedVaultSession) {
		if(busy) return;
		final long request=++deleteRequest;
		try { checkDeleteSession(expectedAppSession,expectedVaultSession,request); }
		catch(IOException ignored) { render(); return; }
		setBusy(true); status.setText(R.string.hmac_deleting);
		executor.execute(()->{
			boolean removed=false;
			long completedGeneration=expectedVaultSession;
			try {
				checkDeleteSession(expectedAppSession,expectedVaultSession,request);
				removed=HmacKeyDeletion.delete(profileId,expectedVaultSession,store::saveEncrypted,
					()->checkDeleteSession(expectedAppSession,expectedVaultSession,request));
				completedGeneration=VaultSession.generation();
				if(removed) VaultUi.app(this).recoveryUnlocked(completedGeneration);
			} catch(Exception ignored) { }
			final boolean deleted=removed;
			final long resultGeneration=completedGeneration;
			runOnUiThread(()->{
				if(!alive) return;
				setBusy(false); render();
				final YkDroidApplication app=VaultUi.app(this);
				if(resumed && request==deleteRequest && app.vaultOpen()
						&& app.sessionGeneration()==expectedAppSession && VaultSession.generation()==resultGeneration)
					status.setText(deleted?R.string.hmac_deleted:R.string.hmac_delete_failed);
			});
		});
	}

	private void openOperation(String id, boolean verify) {
		if (!VaultSession.isUnlocked()) { render(); return; }
		if (!verify) {
			try { if (!BackupExportState.wasExported(this, store.readEncrypted())) { render(); return; } }
			catch (IOException e) { showMessage(R.string.backup_error_title, getString(R.string.vault_read_failed)); return; }
		}
		startActivity(new Intent(this, KeyOperationActivity.class).putExtra(KeyOperationActivity.PROFILE_ID, id).putExtra(KeyOperationActivity.VERIFY_ONLY, verify));
	}

    private void promptUnlock() {
        if (!busy) VaultUi.app(this).requestAppAccess(this);
    }

    private void promptCreate() {
        if (!VaultUi.app(this).vaultOpen() || !VaultSession.isUnlocked()) { promptUnlock(); return; }
        final long expected = VaultSession.generation();
        final LinearLayout fields = form();
        fields.addView(VaultUi.text(this,getString(R.string.create_hmac_help),15));
        final EditText name = new EditText(this);
        name.setHint(R.string.profile_name); name.setSingleLine(true); name.setSaveEnabled(false);
        VaultUi.trackInput(name); fields.addView(name);
        final Spinner slot = new Spinner(this);
        slot.setAdapter(new ArrayAdapter<>(this,android.R.layout.simple_spinner_dropdown_item,getResources().getStringArray(R.array.setup_slots)));
        slot.setSelection(1);
        final LinearLayout hardware=VaultUi.column(this); hardware.setVisibility(View.GONE);
        VaultUi.action(this,fields,R.string.physical_key_options,()->hardware.setVisibility(hardware.getVisibility()==View.VISIBLE?View.GONE:View.VISIBLE));
        hardware.addView(slot);
        final CheckBox touch = new CheckBox(this); touch.setText(R.string.require_touch); touch.setChecked(true); hardware.addView(touch);
        fields.addView(hardware);
        final AlertDialog dialog = new AlertDialog.Builder(this).setTitle(R.string.create_profile)
                .setView(scrollable(fields)).setNegativeButton(android.R.string.cancel,null).setPositiveButton(R.string.create_profile,null).create();
        secure(dialog); activeForm = dialog;
        dialog.setOnShowListener(ignored -> dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(view -> {
            String label = name.getText().toString().trim();
            if (label.isEmpty() || label.length() > HmacProfile.MAX_LABEL_LENGTH) { name.setError(getString(R.string.profile_name_required)); return; }
            final char[] internalPassword;
            final List<HmacProfile> entries;
            synchronized (VaultSession.class) {
                if (!VaultUi.app(this).vaultOpen() || VaultSession.generation() != expected) { dialog.dismiss(); render(); return; }
                internalPassword = VaultSession.password(); entries = VaultSession.copyProfiles();
            }
            final int selectedSlot = slot.getSelectedItemPosition()+1;
            final boolean requireTouch = touch.isChecked(); dialog.dismiss();
            runTask(() -> {
                boolean transferred = false;
                try {
                    entries.add(HmacProfile.generate(label,selectedSlot,requireTouch));
                    byte[] encrypted = BackupCodec.encrypt(entries,internalPassword);
                    try {
                        synchronized (VaultSession.class) {
                            checkSession(expected); store.saveEncrypted(encrypted);
                            VaultSession.unlock(entries,internalPassword); transferred = true;
                            VaultUi.app(this).recoveryUnlocked(VaultSession.generation());
                        }
                    } finally { Arrays.fill(encrypted,(byte)0); }
                } finally { Arrays.fill(internalPassword,'\0'); if (!transferred) destroy(entries); }
            });
        }));
        dialog.show();
    }
	private void chooseExport() {
		final Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
				.setType("application/octet-stream").putExtra(Intent.EXTRA_TITLE, "ykDroid-backup.ykb");
		startActivityForResult(intent, EXPORT);
	}

	private void chooseImport() {
		if (!VaultUi.app(this).vaultOpen()) { promptUnlock(); return; }
		if (store.exists()) {
			new AlertDialog.Builder(this).setTitle(R.string.import_backup).setMessage(R.string.import_replace_help)
					.setNegativeButton(android.R.string.cancel, null).setPositiveButton(R.string.continue_import, (dialog, which) -> launchImport()).show();
		} else launchImport();
	}

	private void launchImport() {
		startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE).setType("*/*"), IMPORT);
	}

	@Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
		super.onActivityResult(requestCode, resultCode, data);
		if (resultCode != RESULT_OK || data == null || data.getData() == null) return;
		final Uri document = data.getData();
		if (!"content".equals(document.getScheme())) {
			showMessage(R.string.backup_error_title, getString(R.string.backup_invalid_document));
			return;
		}
		if (requestCode == EXPORT) runTask(() -> {
			final long expected=VaultSession.generation(); checkSession(expected);
			final byte[] encrypted=VaultUi.app(this).sharedVault().exportProfiles();
			final byte[] local=store.readEncrypted();
			try {
				checkSession(expected);
				try (OutputStream output = getContentResolver().openOutputStream(document, "wt")) {
					if (output == null) throw new IOException("Could not open the selected file.");
					output.write(encrypted); output.flush();
				}
				checkSession(expected); BackupExportState.markExported(this,local);
			} finally { Arrays.fill(encrypted,(byte)0); Arrays.fill(local,(byte)0); }
			postMessage(R.string.backup_exported_title, R.string.backup_exported);
		});
		else if (requestCode == IMPORT) promptImport(document);
	}

	private void promptImport(final Uri document) {
		if (!VaultUi.app(this).vaultOpen()) { promptUnlock(); return; }
		final EditText password = passwordField(R.string.backup_password);
		final AlertDialog dialog = new AlertDialog.Builder(this).setTitle(R.string.import_backup).setMessage(R.string.password_import_help)
				.setView(password).setNegativeButton(android.R.string.cancel, null).setPositiveButton(R.string.import_backup, null).create();
		secure(dialog);
		activeForm = dialog;
		dialog.setOnShowListener(ignored -> dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(view -> {
			final char[] passphrase = readPassword(password);
			if (passphrase.length == 0) { password.setError(getString(R.string.password_required)); return; }
			password.getText().clear(); dialog.dismiss();
			final long generation = VaultSession.generation();
			final char[] internalPassword=VaultSession.password();
			runTask(() -> {
				List<HmacProfile> entries = null;
				boolean transferred = false;
				try {
					final byte[] source = readDocument(document);
					try { entries = BackupCodec.decrypt(source, passphrase); } finally { Arrays.fill(source,(byte)0); }
					final byte[] encrypted=BackupCodec.encrypt(entries,internalPassword);
					try {
					synchronized (VaultSession.class) {
						checkSession(generation);
						store.saveEncrypted(encrypted);
						VaultSession.unlock(entries, internalPassword);
						VaultUi.app(this).recoveryUnlocked(VaultSession.generation());
						transferred = true;
						BackupExportState.markExported(this, encrypted);
					}
					} finally { Arrays.fill(encrypted,(byte)0); }
					postMessage(R.string.backup_imported_title, R.string.backup_imported);
				} finally { Arrays.fill(passphrase, '\0'); Arrays.fill(internalPassword,'\0'); if (!transferred) destroy(entries); }
			});
		}));
		dialog.setOnDismissListener(ignored -> password.getText().clear());
		dialog.show();
	}

	private byte[] readDocument(Uri uri) throws IOException {
		try (InputStream input = getContentResolver().openInputStream(uri)) {
			if (input == null) throw new IOException("Could not open the selected backup.");
			final ByteArrayOutputStream output = new ByteArrayOutputStream();
			final byte[] buffer = new byte[4096];
			int read;
			while ((read = input.read(buffer)) != -1) {
				if (output.size() + read > BackupCodec.MAX_FILE_SIZE) throw new IOException("The backup is too large.");
				output.write(buffer, 0, read);
			}
			return output.toByteArray();
		}
	}

	private void checkSession(long expected) throws IOException {
		if (!alive || !VaultUi.app(this).vaultOpen() || VaultSession.generation() != expected) throw new IOException("The session was locked. Please unlock your vault and try again.");
	}

	private void runTask(Work work) {
		setBusy(true);
		executor.execute(() -> {
			try { work.run(); }
			catch (Exception e) {
				final String message = e instanceof BackupCodec.BackupException || e instanceof IOException || e instanceof IllegalArgumentException
						? e.getMessage() : getString(R.string.backup_failed);
				runOnUiThread(() -> { if (alive) showMessage(R.string.backup_error_title, message); });
			} finally { runOnUiThread(() -> { if (alive) { setBusy(false); render(); } }); }
		});
	}

	private void setBusy(boolean value) {
		busy = value;
		progress.setVisibility(value ? View.VISIBLE : View.GONE);
		unlock.setEnabled(!value); create.setEnabled(!value); export.setEnabled(!value); importBackup.setEnabled(!value); lock.setEnabled(!value);
		for (int i = 0; i < profiles.getChildCount(); i++) {
			profiles.getChildAt(i).setEnabled(!value);
		}
	}

	private LinearLayout form() {
		final LinearLayout form = new LinearLayout(this);
		form.setOrientation(LinearLayout.VERTICAL);
		form.setPadding(dp(24), dp(12), dp(24), dp(12));
		return form;
	}
	private ScrollView scrollable(View content) {
		final ScrollView scroll = new ScrollView(this);
		scroll.addView(content);
		return scroll;
	}
	private EditText passwordField(int hint) {
		final EditText field = new EditText(this);
		field.setHint(hint);
		field.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
		field.setSingleLine(true);
		field.setSaveEnabled(false);
		if (Build.VERSION.SDK_INT >= 26) field.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
		VaultUi.trackInput(field);
		return field;
	}
	private static char[] readPassword(EditText field) {
		final char[] password = new char[field.length()];
		field.getText().getChars(0, field.length(), password, 0);
		return password;
	}
	private static void destroy(List<HmacProfile> profiles) { if (profiles != null) for (HmacProfile entry : profiles) entry.destroy(); }
	private static void secure(AlertDialog dialog) { if (dialog.getWindow() != null) dialog.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE); }
	private void showMessage(int title, String message) { new AlertDialog.Builder(this).setTitle(title).setMessage(message).setPositiveButton(android.R.string.ok, null).show(); }
	private void postMessage(int title, int message) { runOnUiThread(() -> { if (alive) showMessage(title, getString(message)); }); }
	private int dp(int value) { return Math.round(value * getResources().getDisplayMetrics().density); }
	@Override protected void onStop() {
		resumed=false; deleteRequest++;
		if (activeForm != null) { activeForm.dismiss(); activeForm = null; }
		super.onStop();
	}
	@Override protected void onDestroy() { alive = false; VaultUi.app(this).unlisten(this); executor.shutdown(); super.onDestroy(); }
}
