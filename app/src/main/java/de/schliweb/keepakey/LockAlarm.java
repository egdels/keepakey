package de.schliweb.keepakey;

import android.app.AlarmManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.SystemClock;
import java.lang.ref.WeakReference;

/**
 * Locks the app some time after it was left. Android freezes apps in the background, and their
 * timers with them, so the decrypted entries would stay in memory; the alarm gets through.
 */
public final class LockAlarm extends BroadcastReceiver {
    private static WeakReference<MainActivity> left = new WeakReference<>(null);

    static void set(MainActivity activity, long delay) {
        left = new WeakReference<>(activity);
        Context app = activity.getApplicationContext();
        app.getSystemService(AlarmManager.class)
                .setAndAllowWhileIdle(
                        AlarmManager.ELAPSED_REALTIME_WAKEUP,
                        SystemClock.elapsedRealtime() + delay,
                        alarm(app));
    }

    static void cancel(MainActivity activity) {
        left = new WeakReference<>(null);
        Context app = activity.getApplicationContext();
        app.getSystemService(AlarmManager.class).cancel(alarm(app));
    }

    private static PendingIntent alarm(Context app) {
        return PendingIntent.getBroadcast(
                app,
                0,
                new Intent(app, LockAlarm.class),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    }

    @Override
    public void onReceive(Context context, Intent intent) {
        MainActivity activity = left.get();
        if (activity != null) {
            activity.lock();
        }
    }
}
