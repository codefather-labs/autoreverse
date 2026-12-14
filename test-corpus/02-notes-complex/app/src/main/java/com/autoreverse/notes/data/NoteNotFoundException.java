package com.autoreverse.notes.data;

public class NoteNotFoundException extends Exception {
    private final int missingId;

    public NoteNotFoundException(int missingId) {
        super("Note not found: " + missingId);
        this.missingId = missingId;
    }

    public int getMissingId() {
        return missingId;
    }
}
