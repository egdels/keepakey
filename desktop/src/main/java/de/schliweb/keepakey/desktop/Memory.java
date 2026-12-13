package de.schliweb.keepakey.desktop;

import java.util.ArrayList;
import java.util.List;

/**
 * Java cannot overwrite a text, only forget it, and then it stays in memory until something else
 * needs the space. After locking, and whenever something secret was shown or read, this makes sure
 * that something does.
 */
final class Memory {
    private static final int[] PIECES = {1 << 20, 1 << 14, 1 << 10};

    /** Counts up whenever the memory is needed for something else. */
    private static volatile int turn;

    private Memory() {}

    static void use() {
        turn++;
    }

    /** At once, for when there is no time; then {@code done}, on another thread. */
    static void wipeNow(Runnable done) {
        int mine = ++turn;
        Thread thread =
                new Thread(
                        () -> {
                            try {
                                Thread.sleep(200); // for the window to let go of what it showed
                                wipe(mine);
                            } catch (InterruptedException e) {
                                // then without
                            } finally {
                                done.run();
                            }
                            if (mine == turn) {
                                wipe(); // for what is let go of only later
                            }
                        },
                        "memory");
        thread.setDaemon(true);
        thread.start();
    }

    /** Beside everything else, some times within the next seconds. */
    static void wipe() {
        int mine = ++turn;
        Thread thread =
                new Thread(
                        () -> {
                            // Again and again: the toolkit lets go of some things only after a while.
                            for (int wait : new int[] {300, 2000, 5000}) {
                                try {
                                    Thread.sleep(wait);
                                } catch (InterruptedException e) {
                                    return;
                                }
                                if (mine == turn) {
                                    wipe(mine);
                                }
                            }
                        },
                        "memory");
        thread.setDaemon(true);
        thread.start();
    }

    /**
     * Only what the app already has is overwritten. Asking the system for more would reach nothing
     * old, and at the limit others would go without: whatever they were about to do would be lost.
     */
    private static void wipe(int mine) {
        System.gc();
        Runtime runtime = Runtime.getRuntime();
        long size = runtime.totalMemory();
        List<byte[]> pieces = new ArrayList<>();
        try {
            for (int piece : PIECES) { // the small ones for what is left between the large ones
                while (mine == turn
                        && runtime.totalMemory() <= size
                        && runtime.freeMemory() > 2 * piece) {
                    pieces.add(new byte[piece]); // Java fills it with zeros
                }
            }
        } catch (OutOfMemoryError e) {
            // then it is full, too
        }
        pieces.clear();
        System.gc();
    }
}
