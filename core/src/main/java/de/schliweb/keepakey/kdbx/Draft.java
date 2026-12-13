package de.schliweb.keepakey.kdbx;

import de.schliweb.keepakey.kdbx.Entry.Extra;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;

/** What the user edits: the entry's own texts, links to other entries as they are written. */
public record Draft(
        String title,
        String userName,
        Secret password,
        String url,
        String notes,
        List<Extra> extras) {

    public static final Draft EMPTY = new Draft("", "", "", "", "", List.of());

    public Draft {
        extras = List.copyOf(extras);
    }

    public Draft(
            String title,
            String userName,
            String password,
            String url,
            String notes,
            List<Extra> extras) {
        this(title, userName, Secret.plain(password), url, notes, extras);
    }

    /** One that can still be read after its database is gone. */
    public Draft plain() {
        List<Extra> plain = new ArrayList<>();
        for (Extra extra : extras) {
            plain.add(new Extra(extra.name(), extra.value().text(), extra.hidden()));
        }
        return new Draft(title, userName, password.text(), url, notes, plain);
    }

    @Override
    public String toString() {
        return "Draft";
    }

    /**
     * @param conflicts the names of the fields that both have changed differently. There the typed
     *     one stays.
     */
    public record Merged(Draft draft, List<String> conflicts) {
        @Override
        public String toString() {
            return "Merged";
        }
    }

    /** Brings together what was typed and what another program has written since {@code before}. */
    public static Merged merge(Draft before, Draft typed, Draft theirs) {
        List<String> conflicts = new ArrayList<>();
        class Fields {
            <T> T merge(String name, Function<Draft, T> field) {
                T old = field.apply(before);
                T mine = field.apply(typed);
                T other = field.apply(theirs);
                if (mine.equals(old)) {
                    return other;
                }
                if (!other.equals(old) && !other.equals(mine)) {
                    conflicts.add(name);
                }
                return mine;
            }
        }
        Fields fields = new Fields();
        String title = fields.merge("Title", Draft::title);
        String userName = fields.merge("UserName", Draft::userName);
        Secret password = fields.merge("Password", Draft::password);
        String url = fields.merge("URL", Draft::url);
        String notes = fields.merge("Notes", Draft::notes);

        List<Extra> extras = new ArrayList<>();
        for (Extra mine : typed.extras) {
            Extra old = before.extra(mine.name());
            Extra other = theirs.extra(mine.name());
            if (mine.equals(old)) {
                if (other != null) {
                    extras.add(other);
                }
                continue;
            }
            if (!java.util.Objects.equals(other, old) && !mine.equals(other)) {
                conflicts.add(mine.name());
            }
            extras.add(mine);
        }
        for (Extra other : theirs.extras) {
            if (typed.extra(other.name()) == null) {
                Extra old = before.extra(other.name());
                if (old == null) {
                    extras.add(other);
                } else if (!other.equals(old)) {
                    extras.add(other); // deleted here, changed there: rather keep it
                    conflicts.add(other.name());
                }
            }
        }
        return new Merged(new Draft(title, userName, password, url, notes, extras), conflicts);
    }

    private Extra extra(String name) {
        for (Extra extra : extras) {
            if (extra.name().equals(name)) {
                return extra;
            }
        }
        return null;
    }
}
