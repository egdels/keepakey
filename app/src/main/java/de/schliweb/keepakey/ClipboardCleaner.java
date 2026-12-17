package de.schliweb.keepakey;

import android.app.AlarmManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.os.Handler;
import android.os.Looper;
import android.os.PersistableBundle;
import android.os.SystemClock;
import java.lang.ref.WeakReference;

/**
 * Copies a value and empties the clipboard again a little later, and locks the app some time after
 * it was left. Android freezes apps in the background, and their timers with them; an alarm gets
 * through, but only about one a minute. So the earlier of the two does both: emptying also locks
 * an app that was left. They are two alarms all the same: the one for emptying has to outlive the
 * process, which ends once locked, and nothing a later process does about locking may touch it.
 */
public final class ClipboardCleaner extends BroadcastReceiver {
    private static final long DELAY = 30_000;
    private static final String CLEAR = "de.schliweb.keepakey.CLEAR";
    private static final String LOCK = "de.schliweb.keepakey.LOCK";
    private static final Handler HANDLER = new Handler(Looper.getMainLooper());
    private static final Runnable CLEARING = ClipboardCleaner::clearNow;

    /** When to empty the clipboard, or 0. */
    private static long clearAt;

    /** When to lock, or 0. */
    private static long lockAt;

    private static WeakReference<MainActivity> left = new WeakReference<>(null);
    private static Context app;

    static void copy(Context context, String value) {
        app = context.getApplicationContext();
        ClipData clip = ClipData.newPlainText("", value);
        PersistableBundle extras = new PersistableBundle();
        // ClipDescription.EXTRA_IS_SENSITIVE: the system's preview shows dots instead of the value.
        extras.putBoolean("android.content.extra.IS_SENSITIVE", true);
        clip.getDescription().setExtras(extras);
        app.getSystemService(ClipboardManager.class).setPrimaryClip(clip);
        clearAt = SystemClock.elapsedRealtime() + DELAY;
        HANDLER.removeCallbacks(CLEARING);
        HANDLER.postDelayed(CLEARING, DELAY);
        setAlarm(CLEAR, clearAt);
    }

    /** How long until the clipboard is emptied, and the app locked if it was left by then. */
    static long timeLeft() {
        return clearAt == 0
                ? Long.MAX_VALUE
                : Math.max(0, clearAt - SystemClock.elapsedRealtime());
    }

    static void lockLater(MainActivity activity, long delay) {
        app = activity.getApplicationContext();
        left = new WeakReference<>(activity);
        lockAt = SystemClock.elapsedRealtime() + delay;
        setAlarm(LOCK, lockAt);
    }

    static void lockNoMore(MainActivity activity) {
        app = activity.getApplicationContext();
        if (left.get() != null && left.get() != activity) {
            return; // Android has replaced it, and the new one was left
        }
        left = new WeakReference<>(null);
        if (lockAt != 0) {
            lockAt = 0;
            setAlarm(LOCK, 0);
        }
    }

    /**
     * The action tells the two alarms apart, for Android as well: setting or cancelling the one
     * leaves the other alone, also one that an earlier process has set.
     *
     * @param at 0 to cancel it
     */
    private static void setAlarm(String what, long at) {
        AlarmManager alarms = app.getSystemService(AlarmManager.class);
        PendingIntent alarm =
                PendingIntent.getBroadcast(
                        app,
                        0,
                        new Intent(app, ClipboardCleaner.class).setAction(what),
                        PendingIntent.FLAG_IMMUTABLE);
        if (at == 0) {
            alarms.cancel(alarm);
        } else {
            alarms.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, at, alarm);
        }
    }

    /**
     * In the background an app may not look at the clipboard, so it is emptied without knowing
     * whether the value is still in there. An app that was left is locked as well: the value had
     * its time to be pasted elsewhere.
     */
    private static void clearNow() {
        HANDLER.removeCallbacks(CLEARING);
        clearAt = 0;
        app.getSystemService(ClipboardManager.class).clearPrimaryClip();
        setAlarm(CLEAR, 0);
        lockIfLeft();
    }

    private static void lockIfLeft() {
        MainActivity activity = left.get();
        if (activity != null) {
            activity.lock();
        }
    }

    @Override
    public void onReceive(Context context, Intent intent) {
        app = context.getApplicationContext();
        // The alarm to empty counts even if this process knows of nothing copied: an earlier one
        // may have set it.
        if (CLEAR.equals(intent.getAction())) {
            clearNow();
        } else {
            lockIfLeft();
        }
    }
}
