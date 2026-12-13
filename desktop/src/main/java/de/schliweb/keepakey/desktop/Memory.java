package de.schliweb.keepakey.desktop;

import java.util.ArrayList;
import java.util.List;

/**
 * Java cannot overwrite a text, only forget it, and then it stays in memory until something else
 * needs the space. After locking this makes sure that something does.
 */
final class Memory {
    private static final int PIECE = 1 << 20;

    /** Counts up whenever the memory is needed for something else. */
    private static volatile int turn;

    private Memory() {}

    static void use() {
        turn++;
    }

    /** Beside everything else, once the window shows that it is locked. */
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
            while (mine == turn
                    && runtime.totalMemory() <= size
                    && runtime.freeMemory() > 2 * PIECE) {
                pieces.add(new byte[PIECE]); // Java fills it with zeros
            }
        } catch (OutOfMemoryError e) {
            // then it is full, too
        }
        pieces.clear();
        System.gc();
    }
}
