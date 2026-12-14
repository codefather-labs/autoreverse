package com.autoreverse.notes.model;

public class Note {
    private final int id;
    private final String category;
    private final String title;
    private final int priority;

    public Note(int id, String category, String title, int priority) {
        this.id = id;
        this.category = category;
        this.title = title;
        this.priority = priority;
    }

    public int getId() {
        return id;
    }

    public String getCategory() {
        return category;
    }

    public String getTitle() {
        return title;
    }

    public int getPriority() {
        return priority;
    }

    public String formatLine() {
        return "#" + id + "[" + category + ":p" + priority + "] " + title;
    }
}
