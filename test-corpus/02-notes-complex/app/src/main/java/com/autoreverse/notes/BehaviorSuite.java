package com.autoreverse.notes;

import com.autoreverse.notes.data.NoteNotFoundException;
import com.autoreverse.notes.data.NoteRepository;
import com.autoreverse.notes.model.Note;

public class BehaviorSuite {
    public static String runAll() {
        NoteRepository repo = new NoteRepository();
        repo.put(new Note(1, "home", "Groceries", 2));
        repo.put(new Note(2, "urgent", "Patch Security", 5));
        repo.put(new Note(3, "work", "Sprint Plan", 4));
        repo.put(new Note(4, "misc", "Idea", 1));

        StringBuilder sb = new StringBuilder();
        sb.append("total=").append(repo.totalWeightedScore()).append('\n');
        for (Note n : repo.listSortedByScore()) {
            sb.append(n.formatLine()).append('\n');
        }
        try {
            sb.append("found2=").append(repo.getOrThrow(2).getTitle()).append('\n');
        } catch (NoteNotFoundException ex) {
            sb.append("unexpected=").append(ex.getMessage()).append('\n');
        }
        try {
            repo.getOrThrow(99);
            sb.append("missing=NONE\n");
        } catch (NoteNotFoundException ex) {
            sb.append("missingId=").append(ex.getMissingId()).append(",msg=").append(ex.getMessage()).append('\n');
        }
        return sb.toString();
    }

    public static void main(String[] args) {
        System.out.print(runAll());
    }
}
