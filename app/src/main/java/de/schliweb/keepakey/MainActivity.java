package de.schliweb.keepakey;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.SharedPreferences;
import android.database.Cursor;
import android.graphics.Typeface;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.provider.DocumentsContract;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.KeyEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;
import android.view.WindowManager;
import android.view.inputmethod.InputMethodManager;
import android.widget.BaseAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.ImageButton;
import android.widget.ListView;
import android.widget.TextView;
import android.widget.Toast;
import android.window.OnBackInvokedCallback;
import android.window.OnBackInvokedDispatcher;
import de.schliweb.keepakey.kdbx.Entry;
import de.schliweb.keepakey.kdbx.KdbxException;
import de.schliweb.keepakey.kdbx.KeyFile;
import de.schliweb.keepakey.kdbx.Secret;
import de.schliweb.keepakey.kdbx.Vault;
import java.io.ByteArrayOutputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.text.DateFormat;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.function.Consumer;
import javax.crypto.Cipher;

/**
 * The whole app: locked, the list of entries, or one entry. What was read is only kept in this
 * object, so it is gone with the lock, and with the activity.
 */
public final class MainActivity extends Activity {
    private static final int CHOOSE = 1;
    private static final int CHOOSE_KEY_FILE = 2;

    /** Any file may serve as a key file, but one this large was picked by mistake. */
    private static final int MAX_KEY_FILE = 16 << 20;

    /** Without a touch, and after leaving the app (long enough to paste a password elsewhere). */
    private static final long LOCK_AFTER_IDLE = 120_000;

    private static final long LOCK_AFTER_LEAVING = 60_000;

    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable lockLater = this::lock;
    private final List<Entry> shown = new ArrayList<>();
    private final BroadcastReceiver screenOff =
            new BroadcastReceiver() {
                @Override
                public void onReceive(Context context, Intent intent) {
                    lock();
                }
            };

    private SharedPreferences settings;
    private QuickUnlock quick;
    private LastCopy lastCopy;
    private KeyFileStore keyFile;

    /** The password has changed, so the quick unlocking is to be set up with the new one. */
    private boolean renewQuick;

    private CancellationSignal prompt;
    private List<Entry> entries;

    /** Null while locked. */
    private Vault vault;
    private Adapter adapter;
    private long lockAt;
    private boolean started;
    private Object backCallback;

    /** Counts the attempts to unlock, so that one the user has left behind has no effect. */
    private int attempt;

    private Thread worker;

    /** Counts the questions for the file's name and date, whose answer may come late. */
    private int lookup;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        if (!BuildConfig.ALLOW_SCREENSHOTS) {
            getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        }
        if (Build.VERSION.SDK_INT >= 31) {
            getWindow().setHideOverlayWindows(true);
        }
        settings = getSharedPreferences("settings", MODE_PRIVATE);
        lastCopy = new LastCopy(this);
        keyFile = new KeyFileStore(settings);
        quick = new QuickUnlock(this, settings);
        setContentView(R.layout.main);
        View root = findViewById(R.id.root);
        root.setOnApplyWindowInsetsListener(MainActivity::keepClearOfBars);

        findViewById(R.id.choose).setOnClickListener(v -> choose(CHOOSE));
        findViewById(R.id.key_file).setOnClickListener(v -> choose(CHOOSE_KEY_FILE));
        findViewById(R.id.unlock)
                .setOnClickListener(
                        v -> {
                            if (file() == null) {
                                choose(CHOOSE);
                            } else {
                                unlock();
                            }
                        });
        findViewById(R.id.biometric).setOnClickListener(v -> unlockQuickly());
        findViewById(R.id.quick)
                .setOnClickListener(
                        v -> {
                            if (!((CheckBox) v).isChecked()) {
                                renewQuick = false;
                                quick.forget();
                                showFile();
                            }
                        });
        EditText master = findViewById(R.id.master);
        master.setOnEditorActionListener(
                (v, action, event) -> {
                    if (event == null || event.getAction() == KeyEvent.ACTION_DOWN) {
                        unlock();
                    }
                    return true;
                });

        adapter = new Adapter();
        ListView list = findViewById(R.id.entries);
        list.setAdapter(adapter);
        list.setEmptyView(findViewById(R.id.empty));
        list.setOnItemClickListener((parent, view, position, id) -> open(shown.get(position)));
        EditText search = findViewById(R.id.search);
        search.addTextChangedListener(
                new TextWatcher() {
                    @Override
                    public void beforeTextChanged(CharSequence s, int start, int count, int after) {}

                    @Override
                    public void onTextChanged(CharSequence s, int start, int before, int count) {}

                    @Override
                    public void afterTextChanged(Editable s) {
                        touched();
                        filter();
                        listenForBack();
                    }
                });
        findViewById(R.id.lock).setOnClickListener(v -> lock());
        findViewById(R.id.lock_detail).setOnClickListener(v -> lock());
        findViewById(R.id.back).setOnClickListener(v -> closeEntry());

        registerReceiver(screenOff, new IntentFilter(Intent.ACTION_SCREEN_OFF));
        lock();
    }

    @SuppressWarnings("deprecation") // the replacement needs Android 11
    private static WindowInsets keepClearOfBars(View view, WindowInsets insets) {
        if (Build.VERSION.SDK_INT >= 30) {
            android.graphics.Insets space =
                    insets.getInsets(
                            WindowInsets.Type.systemBars()
                                    | WindowInsets.Type.displayCutout()
                                    | WindowInsets.Type.ime());
            view.setPadding(space.left, space.top, space.right, space.bottom);
        } else {
            view.setPadding(
                    insets.getSystemWindowInsetLeft(),
                    insets.getSystemWindowInsetTop(),
                    insets.getSystemWindowInsetRight(),
                    insets.getSystemWindowInsetBottom());
        }
        return insets;
    }

    @Override
    protected void onStart() {
        super.onStart();
        started = true;
        LockAlarm.cancel(this);
        if (entries != null && SystemClock.elapsedRealtime() >= lockAt) {
            lock(); // the app was frozen in the background when it was time
        }
        if (entries != null) {
            lockIn(LOCK_AFTER_IDLE);
        } else {
            showFile();
            if (quick.isSet() && quick.isAvailable()) {
                unlockQuickly();
            }
        }
    }

    @Override
    protected void onStop() {
        super.onStop();
        started = false;
        if (entries != null) {
            lockIn(LOCK_AFTER_LEAVING);
            LockAlarm.set(this, LOCK_AFTER_LEAVING);
        } else {
            lock(); // also forgets a password typed halfway
        }
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        unregisterReceiver(screenOff);
        LockAlarm.cancel(this);
        lock();
    }

    @Override
    public void onUserInteraction() {
        super.onUserInteraction();
        touched();
    }

    /** Also called where the on-screen keyboard or TalkBack act, which Android does not report. */
    private void touched() {
        if (entries != null && started) {
            lockIn(LOCK_AFTER_IDLE);
        }
    }

    private void lockIn(long delay) {
        lockAt = SystemClock.elapsedRealtime() + delay;
        handler.removeCallbacks(lockLater);
        handler.postDelayed(lockLater, delay);
    }

    // ------------------------------------------------------------ the file

    private Uri file() {
        String uri = settings.getString("file", null);
        return uri == null ? null : Uri.parse(uri);
    }

    private void choose(int what) {
        Intent intent =
                new Intent(Intent.ACTION_OPEN_DOCUMENT)
                        .addCategory(Intent.CATEGORY_OPENABLE)
                        .setType("*/*"); // Android knows no type for .kdbx
        try {
            startActivityForResult(intent, what);
        } catch (ActivityNotFoundException e) {
            error(R.string.error_file);
        }
    }

    @Override
    protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (result != RESULT_OK || data == null || data.getData() == null) {
            return;
        }
        Uri chosen = data.getData();
        if (request == CHOOSE_KEY_FILE) {
            lock();
            useKeyFile(chosen);
            return;
        }
        int read = Intent.FLAG_GRANT_READ_URI_PERMISSION;
        try {
            getContentResolver().takePersistableUriPermission(chosen, read);
        } catch (SecurityException e) {
            // Some file apps only lend the file until the app ends; then it is chosen again.
        }
        Uri before = file();
        if (before != null && !before.equals(chosen)) {
            try {
                getContentResolver().releasePersistableUriPermission(before, read);
            } catch (SecurityException e) {
                // was not a lasting one
            }
        }
        if (!chosen.equals(before)) {
            quick.forget();
            renewQuick = false;
            lastCopy.forget();
            this.<TextView>findViewById(R.id.file).setText("");
        }
        settings.edit().putString("file", chosen.toString()).apply();
        lock();
    }

    /**
     * Kept also if another database is chosen: every password is tried with and without it, so it
     * is never in the way.
     */
    private void useKeyFile(Uri chosen) {
        int mine = attempt;
        busy(true);
        new Thread(
                        () -> {
                            int message = R.string.key_file_set;
                            try (InputStream in = getContentResolver().openInputStream(chosen)) {
                                if (in == null) {
                                    throw new FileNotFoundException();
                                }
                                byte[] bytes = readSome(in);
                                if (bytes.length == 0 || bytes.length > MAX_KEY_FILE) {
                                    throw new IOException();
                                }
                                keyFile.store(KeyFile.key(bytes));
                            } catch (GeneralSecurityException
                                    | IOException
                                    | KdbxException
                                    | RuntimeException e) {
                                message = R.string.error_key_file;
                            }
                            int text = message;
                            handler.post(
                                    () -> {
                                        if (mine == attempt) {
                                            busy(false);
                                            error(text);
                                            visible(R.id.key_file, text == R.string.error_key_file);
                                            findViewById(R.id.master).requestFocus();
                                        }
                                    });
                        },
                        "key file")
                .start();
    }

    private static byte[] readSome(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[16384];
        int n = in.read(buffer);
        while (n >= 0 && out.size() <= MAX_KEY_FILE) {
            out.write(buffer, 0, n);
            n = in.read(buffer);
        }
        return out.toByteArray();
    }

    /** The file's name and date, so that an old copy is not mistaken for the current file. */
    private void showFile() {
        Uri file = file();
        int mine = ++lookup;
        if (file == null) {
            this.<TextView>findViewById(R.id.file).setText(R.string.welcome);
        } else {
            // The app the file comes from may ask the network first; the screen does not wait.
            new Thread(
                            () -> {
                                String text = describe(file);
                                handler.post(
                                        () -> {
                                            if (mine == lookup) {
                                                this.<TextView>findViewById(R.id.file).setText(text);
                                            }
                                        });
                            },
                            "file")
                    .start();
        }
        visible(R.id.master, file != null);
        visible(R.id.choose, file != null);
        boolean available = file != null && quick.isAvailable();
        visible(R.id.quick, available);
        visible(R.id.biometric, available && quick.isSet());
        this.<CheckBox>findViewById(R.id.quick).setChecked(quick.isSet() || renewQuick);
        this.<Button>findViewById(R.id.unlock)
                .setText(file == null ? R.string.choose_file : R.string.unlock);
    }

    private String describe(Uri file) {
        String name = file.getLastPathSegment();
        long changed = 0;
        String[] columns = {
            DocumentsContract.Document.COLUMN_DISPLAY_NAME,
            DocumentsContract.Document.COLUMN_LAST_MODIFIED
        };
        try (Cursor cursor = getContentResolver().query(file, columns, null, null, null)) {
            if (cursor != null && cursor.moveToFirst()) {
                name = cursor.getString(0);
                changed = cursor.getLong(1);
            }
        } catch (RuntimeException e) {
            // gone, or its app is; opening it says so
        }
        return changed > 0 ? name + "\n" + getString(R.string.file_date, date(changed)) : name;
    }

    private static String date(long time) {
        return DateFormat.getDateTimeInstance(DateFormat.LONG, DateFormat.SHORT)
                .format(new Date(time));
    }

    private byte[] readFile(Uri uri) throws IOException, KdbxException {
        try (InputStream in = getContentResolver().openInputStream(uri)) {
            if (in == null) {
                throw new FileNotFoundException();
            }
            return Vault.load(in);
        }
    }

    /**
     * What came of an attempt to unlock: the entries, or the message why not.
     *
     * @param changed when one of them was last changed, or null
     */
    private record Outcome(
            Vault vault, List<Entry> entries, Instant changed, boolean isOldCopy, int error) {
        static Outcome of(byte[] database, byte[] key, boolean isOldCopy) throws KdbxException {
            Vault vault = Vault.open(database, key);
            vault.forgetKey();
            return new Outcome(vault, vault.entries(), vault.lastChange(), isOldCopy, 0);
        }

        void forget() {
            if (vault != null) {
                vault.forget();
            }
        }

        @Override
        public String toString() {
            return "Outcome";
        }
    }

    private Outcome open(Uri file, byte[] key) {
        int error;
        try {
            byte[] bytes = readFile(file);
            Outcome outcome = Outcome.of(bytes, key, false);
            try {
                lastCopy.write(bytes);
            } catch (IOException e) {
                // then without; the file itself is there
            }
            return outcome;
        } catch (KdbxException e) {
            error = message(e.reason());
        } catch (IOException | RuntimeException e) {
            error = R.string.error_file;
        }
        if (error == R.string.error_file
                || error == R.string.error_damaged
                || error == R.string.error_not_kdbx) {
            try {
                return Outcome.of(lastCopy.read(), key, true);
            } catch (KdbxException | IOException | RuntimeException e) {
                // no copy, or not for this password: the file's own problem counts
            }
        }
        return new Outcome(null, null, null, false, error);
    }

    // ------------------------------------------------------------ locking

    private void unlock() {
        if (file() == null || !findViewById(R.id.unlock).isEnabled()) {
            return;
        }
        Editable text = this.<EditText>findViewById(R.id.master).getText();
        char[] password = new char[text.length()];
        text.getChars(0, password.length, password, 0);
        // With the key file, and without: it may have been removed from the database, or belong
        // to another one.
        byte[] second = keyFile.load();
        if (second == null) {
            unlock(Vault.key(password, null), null, false);
        } else {
            unlock(Vault.key(password.clone(), second), Vault.key(password, null), false);
            Arrays.fill(second, (byte) 0);
        }
    }

    /**
     * Overwrites the keys when done, unless one is handed on to set up the quick unlocking.
     *
     * @param other tried if {@code key} does not fit; may be null
     */
    private void unlock(byte[] key, byte[] other, boolean quickly) {
        Uri file = file();
        int mine = ++attempt;
        visible(R.id.error, false);
        visible(R.id.key_file, false);
        busy(true);
        worker =
                new Thread(
                        () -> {
                            Outcome outcome = open(file, key);
                            if (other != null && isWrongKey(outcome.error())) {
                                Outcome second = open(file, other);
                                if (second.error() == 0) {
                                    Arrays.fill(key, (byte) 0);
                                    handler.post(() -> unlocked(mine, second, other, quickly));
                                    return;
                                }
                            }
                            if (other != null) {
                                Arrays.fill(other, (byte) 0);
                            }
                            handler.post(() -> unlocked(mine, outcome, key, quickly));
                        },
                        "unlock");
        worker.start();
    }

    private static boolean isWrongKey(int error) {
        return error == R.string.error_password || error == R.string.error_password_or_damaged;
    }

    private static int message(KdbxException.Reason reason) {
        return switch (reason) {
            case WRONG_PASSWORD -> R.string.error_password;
            case WRONG_PASSWORD_OR_DAMAGED -> R.string.error_password_or_damaged;
            case NOT_KDBX -> R.string.error_not_kdbx;
            case UNSUPPORTED -> R.string.error_unsupported;
            case DAMAGED, VERIFICATION -> R.string.error_damaged;
            case TOO_MUCH_MEMORY -> R.string.error_memory;
        };
    }

    private void unlocked(int which, Outcome outcome, byte[] key, boolean quickly) {
        if (which != attempt || !started) {
            Arrays.fill(key, (byte) 0);
            outcome.forget();
            return; // locked or left in the meantime
        }
        busy(false);
        int error = outcome.error();
        if (error != 0) {
            Arrays.fill(key, (byte) 0);
            if (quickly && error == R.string.error_password) {
                quick.forget();
                renewQuick = true;
                showFile();
                error(R.string.quick_changed);
            } else {
                // The saved key stays if the file may only be incomplete; if the password really
                // is another one, entering it replaces the key.
                renewQuick |= quickly && error == R.string.error_password_or_damaged;
                error(error);
            }
            if (isWrongKey(error)) {
                visible(R.id.key_file, !quickly);
                this.<Button>findViewById(R.id.key_file)
                        .setText(keyFile.isSet() ? R.string.other_key_file : R.string.key_file);
                EditText master = findViewById(R.id.master);
                master.setText(""); // or the next attempt would be added to this one
                master.requestFocus();
                getSystemService(InputMethodManager.class).showSoftInput(master, 0);
            }
            return;
        }
        boolean setUp =
                !quickly
                        && (!quick.isSet() || renewQuick)
                        && quick.isAvailable()
                        && this.<CheckBox>findViewById(R.id.quick).isChecked();
        this.<EditText>findViewById(R.id.master).setText("");
        hideKeyboard();
        vault = outcome.vault();
        entries = outcome.entries();
        TextView notice = findViewById(R.id.notice);
        Instant changed = outcome.changed();
        String when = changed == null ? "?" : date(changed.toEpochMilli());
        notice.setText(getString(outcome.isOldCopy() ? R.string.old_copy : R.string.last_change, when));
        notice.setTextColor(getColor(outcome.isOldCopy() ? R.color.error : R.color.muted));
        visible(R.id.notice, !entries.isEmpty());
        lockIn(LOCK_AFTER_IDLE);
        filter();
        show(R.id.list_pane);
        if (setUp) {
            setUpQuickUnlock(key);
        } else {
            Arrays.fill(key, (byte) 0);
        }
    }

    // ------------------------------------------------------------ fingerprint or face

    private interface Released {
        void use(Cipher cipher) throws GeneralSecurityException;
    }

    private void quickFailed(Exception e) {
        if (QuickUnlock.isGone(e)) {
            quick.forget();
            showFile();
            error(R.string.quick_gone);
        } else {
            error(R.string.quick_error);
        }
    }

    private void unlockQuickly() {
        visible(R.id.error, false);
        Cipher cipher;
        try {
            cipher = quick.cipherToLoad();
        } catch (GeneralSecurityException | IOException | RuntimeException e) {
            quickFailed(e);
            return;
        }
        ask(
                R.string.quick_unlock,
                R.string.quick_password,
                cipher,
                released -> unlock(quick.load(released), null, true),
                this::quickFailed,
                () -> {});
    }

    private void setUpQuickUnlock(byte[] key) {
        Consumer<Exception> failed =
                e -> Toast.makeText(this, R.string.quick_failed, Toast.LENGTH_LONG).show();
        Runnable wipe = () -> Arrays.fill(key, (byte) 0);
        Cipher cipher;
        try {
            cipher = quick.cipherToStore();
        } catch (GeneralSecurityException | IOException | RuntimeException e) {
            wipe.run();
            failed.accept(e);
            return;
        }
        ask(
                R.string.quick_set,
                R.string.cancel,
                cipher,
                released -> {
                    quick.store(released, key);
                    renewQuick = false;
                },
                failed,
                wipe);
    }

    /**
     * Asks for the fingerprint or face that releases {@code cipher}. Locking the app takes the
     * question back. {@code done} runs in the end in any case.
     */
    private void ask(
            int title,
            int refuse,
            Cipher cipher,
            Released use,
            Consumer<Exception> failed,
            Runnable done) {
        cancelPrompt();
        CancellationSignal signal = new CancellationSignal();
        prompt = signal;
        BiometricPrompt.Builder builder =
                new BiometricPrompt.Builder(this)
                        .setTitle(getString(title))
                        .setNegativeButton(
                                getString(refuse), getMainExecutor(), (dialog, which) -> done.run());
        if (Build.VERSION.SDK_INT >= 30) {
            builder.setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG);
        }
        builder.build()
                .authenticate(
                        new BiometricPrompt.CryptoObject(cipher),
                        signal,
                        getMainExecutor(),
                        new BiometricPrompt.AuthenticationCallback() {
                            @Override
                            public void onAuthenticationSucceeded(
                                    BiometricPrompt.AuthenticationResult result) {
                                try {
                                    if (!signal.isCanceled()) {
                                        use.use(result.getCryptoObject().getCipher());
                                    }
                                } catch (GeneralSecurityException | RuntimeException e) {
                                    failed.accept(e);
                                } finally {
                                    done.run();
                                }
                            }

                            @Override
                            public void onAuthenticationError(int code, CharSequence message) {
                                done.run(); // refused, or too many attempts: the system said so
                            }
                        });
    }

    private void cancelPrompt() {
        if (prompt != null) {
            prompt.cancel();
            prompt = null;
        }
    }

    private void busy(boolean busy) {
        Button unlock = findViewById(R.id.unlock);
        unlock.setEnabled(!busy);
        unlock.setText(busy ? R.string.unlocking : R.string.unlock);
        findViewById(R.id.master).setEnabled(!busy);
        findViewById(R.id.quick).setEnabled(!busy);
        findViewById(R.id.biometric).setEnabled(!busy);
    }

    private void error(int message) {
        TextView view = findViewById(R.id.error);
        view.setText(message);
        view.setTextColor(getColor(message == R.string.key_file_set ? R.color.text : R.color.error));
        visible(R.id.error, true);
    }

    void lock() {
        show(R.id.locked); // first of all, nothing may delay this
        attempt++;
        if (worker != null) {
            worker.interrupt();
            worker = null;
        }
        LockAlarm.cancel(this);
        cancelPrompt();
        handler.removeCallbacks(lockLater);
        entries = null;
        if (vault != null) {
            vault.forget(); // nothing secret can be read any more, whatever is left in memory
            vault = null;
        }
        shown.clear();
        adapter.notifyDataSetChanged();
        this.<ViewGroup>findViewById(R.id.fields).removeAllViews();
        this.<TextView>findViewById(R.id.title).setText("");
        this.<TextView>findViewById(R.id.path).setText("");
        // Not getText().clear(), which "undo" could take back.
        this.<EditText>findViewById(R.id.search).setText("");
        this.<EditText>findViewById(R.id.master).setText("");
        this.<TextView>findViewById(R.id.notice).setText("");
        visible(R.id.error, false);
        visible(R.id.key_file, false);
        busy(false);
        showFile();
    }

    // ------------------------------------------------------------ the list

    private void filter() {
        shown.clear();
        if (entries == null) {
            return;
        }
        String query = this.<EditText>findViewById(R.id.search).getText().toString();
        String[] words = query.trim().toLowerCase(Locale.getDefault()).split("\\s+");
        for (Entry entry : entries) {
            String all =
                    String.join("\n", entry.title(), entry.userName(), entry.url(), entry.path(), entry.notes())
                            .toLowerCase(Locale.getDefault());
            boolean matches = true;
            for (String word : words) {
                matches &= all.contains(word);
            }
            if (matches) {
                shown.add(entry);
            }
        }
        adapter.notifyDataSetChanged();
        this.<TextView>findViewById(R.id.empty)
                .setText(entries.isEmpty() ? R.string.no_entries : R.string.nothing_found);
    }

    private final class Adapter extends BaseAdapter {
        @Override
        public int getCount() {
            return shown.size();
        }

        @Override
        public Object getItem(int position) {
            return shown.get(position);
        }

        @Override
        public long getItemId(int position) {
            return position;
        }

        @Override
        public View getView(int position, View old, ViewGroup parent) {
            View view = old;
            if (view == null) {
                view = getLayoutInflater().inflate(R.layout.item, parent, false);
            }
            Entry entry = shown.get(position);
            view.<TextView>findViewById(R.id.item_title).setText(title(entry));
            TextView info = view.findViewById(R.id.item_info);
            String between = entry.userName().isEmpty() || entry.path().isEmpty() ? "" : " · ";
            String text = entry.userName() + between + entry.path();
            info.setText(text);
            info.setVisibility(text.isEmpty() ? View.GONE : View.VISIBLE);
            return view;
        }
    }

    private String title(Entry entry) {
        return entry.title().isEmpty() ? getString(R.string.no_title) : entry.title();
    }

    // ------------------------------------------------------------ one entry

    private void open(Entry entry) {
        touched();
        hideKeyboard();
        findViewById(R.id.search).clearFocus(); // so that the next tap there selects the old text
        this.<TextView>findViewById(R.id.title).setText(title(entry));
        this.<TextView>findViewById(R.id.path).setText(entry.path());
        visible(R.id.path, !entry.path().isEmpty());
        ViewGroup fields = findViewById(R.id.fields);
        fields.removeAllViews();
        addField(fields, getString(R.string.user_name), Secret.plain(entry.userName()), false);
        addField(fields, getString(R.string.password), entry.password(), true);
        addField(fields, getString(R.string.previous_password), entry.previousPassword(), true);
        addField(fields, getString(R.string.url), Secret.plain(entry.url()), false);
        for (Entry.Extra extra : entry.extras()) {
            addField(fields, extra.name(), extra.value(), extra.hidden());
        }
        addField(fields, getString(R.string.notes), Secret.plain(entry.notes()), false);
        findViewById(R.id.scroll).scrollTo(0, 0);
        show(R.id.detail_pane);
    }

    private void addField(ViewGroup fields, String name, Secret value, boolean secret) {
        if (value.isEmpty()) {
            return;
        }
        View field = getLayoutInflater().inflate(R.layout.field, fields, false);
        field.<TextView>findViewById(R.id.field_name).setText(name);
        TextView text = field.findViewById(R.id.field_value);
        ImageButton show = field.findViewById(R.id.field_show);
        if (secret) {
            text.setTypeface(Typeface.MONOSPACE);
            reveal(text, show, name, value, false);
            show.setOnClickListener(
                    v -> {
                        touched();
                        reveal(text, show, name, value, !Boolean.TRUE.equals(show.getTag()));
                    });
        } else {
            text.setText(value.text());
            show.setVisibility(View.GONE);
        }
        ImageButton copy = field.findViewById(R.id.field_copy);
        copy.setContentDescription(getString(R.string.copy) + ": " + name);
        copy.setOnClickListener(
                v -> {
                    touched();
                    ClipboardCleaner.copy(this, value.text());
                    Toast.makeText(this, R.string.copied, Toast.LENGTH_LONG).show();
                });
        fields.addView(field);
    }

    private void reveal(TextView text, ImageButton button, String name, Secret value, boolean on) {
        text.setText(on ? value.text() : "••••••••"); // always eight: the length is nobody's business
        text.setContentDescription(on ? null : getString(R.string.hidden));
        button.setTag(on);
        button.setImageResource(on ? R.drawable.ic_hide : R.drawable.ic_show);
        button.setContentDescription(getString(on ? R.string.hide : R.string.show) + ": " + name);
    }

    private void closeEntry() {
        touched();
        this.<ViewGroup>findViewById(R.id.fields).removeAllViews();
        show(R.id.list_pane);
    }

    // ------------------------------------------------------------ screens

    private void show(int pane) {
        visible(R.id.locked, pane == R.id.locked);
        visible(R.id.list_pane, pane == R.id.list_pane);
        visible(R.id.detail_pane, pane == R.id.detail_pane);
        listenForBack();
    }

    private boolean isShown(int id) {
        return findViewById(id).getVisibility() == View.VISIBLE;
    }

    /** In an entry and while searching "back" belongs to the app; elsewhere it leaves it. */
    private boolean wantsBack() {
        return isShown(R.id.detail_pane)
                || isShown(R.id.list_pane)
                        && this.<EditText>findViewById(R.id.search).length() > 0;
    }

    private void back() {
        if (isShown(R.id.detail_pane)) {
            closeEntry();
        } else {
            this.<EditText>findViewById(R.id.search).setText("");
        }
    }

    private void listenForBack() {
        if (Build.VERSION.SDK_INT < 33) {
            return;
        }
        boolean listen = wantsBack();
        if (listen && backCallback == null) {
            OnBackInvokedCallback callback = this::back;
            getOnBackInvokedDispatcher()
                    .registerOnBackInvokedCallback(
                            OnBackInvokedDispatcher.PRIORITY_DEFAULT, callback);
            backCallback = callback;
        } else if (!listen && backCallback != null) {
            getOnBackInvokedDispatcher()
                    .unregisterOnBackInvokedCallback((OnBackInvokedCallback) backCallback);
            backCallback = null;
        }
    }

    @Override
    @SuppressWarnings({"deprecation", "GestureBackNavigation"}) // only for Android 12 and older
    public void onBackPressed() {
        if (wantsBack()) {
            back();
        } else {
            super.onBackPressed();
        }
    }

    private void visible(int id, boolean visible) {
        findViewById(id).setVisibility(visible ? View.VISIBLE : View.GONE);
    }

    private void hideKeyboard() {
        getSystemService(InputMethodManager.class)
                .hideSoftInputFromWindow(findViewById(R.id.root).getWindowToken(), 0);
    }
}
