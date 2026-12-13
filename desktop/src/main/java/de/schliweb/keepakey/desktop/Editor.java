package de.schliweb.keepakey.desktop;

import static de.schliweb.keepakey.desktop.Texts.text;

import de.schliweb.keepakey.kdbx.Draft;
import de.schliweb.keepakey.kdbx.Entry.Extra;
import de.schliweb.keepakey.kdbx.PasswordGenerator;
import de.schliweb.keepakey.kdbx.Vault;
import de.schliweb.keepakey.desktop.Field.Lines;
import de.schliweb.keepakey.desktop.SealedDraft.Editing;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.ChoiceBox;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.util.StringConverter;

/** The fields of an entry that is being edited. */
final class Editor {
    private record Row(VBox view, Field name, Field value, CheckBox hidden) {}

    private final Editing start;
    private final Sheet sheet;
    private final ChoiceBox<Vault.Group> group = new ChoiceBox<>();
    private final Field title;
    private final Field userName;
    private final Field password;
    private final Field url;
    private final Field notes;
    private final VBox extras = new VBox(12);
    private final List<Row> rows = new ArrayList<>();

    Editor(Editing start, List<Vault.Group> groups, String notice, Sheet sheet) {
        this.start = start;
        this.sheet = sheet;
        Draft draft = start.draft();
        title = new Field(text("title"), draft.title(), Lines.ONE, false);
        userName = new Field(text("userName"), draft.userName(), Lines.ONE, false);
        password = new Field(text("password"), draft.password().text(), Lines.ONE, true);
        url = new Field(text("url"), draft.url(), Lines.ONE, false);
        notes = new Field(text("notes"), draft.notes(), Lines.MANY, false);
        if (notice != null) {
            sheet.addText(notice, "notice");
        }
        sheet.add(text("title"), title.view);
        if (start.isNew()) {
            addGroups(groups);
        }
        sheet.add(text("userName"), userName.view);
        Button generate = new Button(text("generate"));
        generate.setMinWidth(Region.USE_PREF_SIZE);
        generate.setOnAction(e -> password.setText(PasswordGenerator.make()));
        password.view.getChildren().add(generate);
        sheet.add(text("password"), password.view);
        sheet.add(text("url"), url.view);
        sheet.add(text("notes"), notes.view);
        Button add = new Button(text("field.add"));
        add.setOnAction(e -> addRow(new Extra("", "", false)).name.focus());
        sheet.add(text("fields"), new VBox(12, extras, add));
        draft.extras().forEach(this::addRow);
        sheet.setFirst(title.control());
    }

    private void addGroups(List<Vault.Group> groups) {
        group.getItems().addAll(groups);
        group.setConverter(
                new StringConverter<>() {
                    @Override
                    public String toString(Vault.Group one) {
                        return one == null || one.path().isEmpty() ? text("topmost") : one.path();
                    }

                    @Override
                    public Vault.Group fromString(String text) {
                        throw new UnsupportedOperationException();
                    }
                });
        for (Vault.Group one : groups) {
            if (one.id().equals(start.group())) {
                group.setValue(one);
            }
        }
        group.setAccessibleText(text("group"));
        group.setMaxWidth(Double.MAX_VALUE);
        sheet.add(text("group"), group);
    }

    private Row addRow(Extra extra) {
        Field name = new Field(text("field.name"), extra.name(), Lines.ONE, false);
        Field value = new Field(
                        text("field.value"),
                        extra.value().text(),
                        Lines.AS_NEEDED,
                        extra.hidden());
        CheckBox hidden = new CheckBox(text("hidden"));
        hidden.setSelected(extra.hidden());
        hidden.setMinWidth(Region.USE_PREF_SIZE);
        hidden.selectedProperty().addListener((p, before, now) -> value.setHidden(now));
        Button remove = new Button(text("delete"));
        remove.setAccessibleText(text("field.remove"));
        remove.setMinWidth(Region.USE_PREF_SIZE);
        HBox.setHgrow(name.view, Priority.ALWAYS);
        HBox top = new HBox(8, name.view, hidden, remove);
        top.setAlignment(javafx.geometry.Pos.CENTER_LEFT);
        Row row = new Row(new VBox(4, top, value.view), name, value, hidden);
        remove.setOnAction(
                e -> {
                    rows.remove(row);
                    extras.getChildren().remove(row.view);
                });
        rows.add(row);
        extras.getChildren().add(row.view);
        return row;
    }

    Sheet sheet() {
        return sheet;
    }

    Field lastValue() {
        return rows.getLast().value;
    }

    /** What is typed right now. */
    Editing editing() {
        List<Extra> fields = new ArrayList<>();
        for (Row row : rows) {
            String name = row.name.value();
            String value = row.value.value();
            if (!name.isEmpty() || !value.isEmpty()) {
                fields.add(new Extra(name, value, row.hidden.isSelected()));
            }
        }
        Draft draft =
                new Draft(
                        title.value(),
                        userName.value(),
                        password.value(),
                        url.value(),
                        notes.value(),
                        fields);
        Vault.Group chosen = group.getValue();
        return new Editing(
                start.id(),
                start.isNew(),
                chosen == null ? start.group() : chosen.id(),
                start.before(),
                draft);
    }

    /** What has to be put right before it can be saved, or null. */
    String problem() {
        Set<String> names = new HashSet<>(Vault.STANDARD);
        for (Extra extra : editing().draft().extras()) {
            if (extra.name().isBlank()) {
                return text("field.unnamed");
            }
            if (!names.add(extra.name())) {
                return text("field.taken", extra.name());
            }
        }
        return null;
    }
}
