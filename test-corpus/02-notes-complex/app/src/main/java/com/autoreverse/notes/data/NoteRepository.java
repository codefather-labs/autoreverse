package com.autoreverse.notes.data;

import com.autoreverse.notes.model.Note;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class NoteRepository {
    private final Map<Integer, Note> store = new LinkedHashMap<Integer, Note>();

    public void put(Note note) {
        store.put(Integer.valueOf(note.getId()), note);
    }

    public Note getOrThrow(int id) throws NoteNotFoundException {
        Note found = store.get(Integer.valueOf(id));
        if (found == null) {
            throw new NoteNotFoundException(id);
        }
        return found;
    }

    public int categoryWeight(String category) {
        switch (category) {
            case "urgent":
                return 100;
            case "work":
                return 50;
            case "home":
                return 20;
            default:
                return 5;
        }
    }

    public List<Note> listSortedByScore() {
        List<Note> list = new ArrayList<Note>(store.values());
        Collections.sort(list, new Comparator<Note>() {
            @Override
            public int compare(Note a, Note b) {
                int scoreA = categoryWeight(a.getCategory()) + a.getPriority() * 10;
                int scoreB = categoryWeight(b.getCategory()) + b.getPriority() * 10;
                if (scoreB != scoreA) {
                    return Integer.compare(scoreB, scoreA);
                }
                return Integer.compare(a.getId(), b.getId());
            }
        });
        return list;
    }

    public int totalWeightedScore() {
        int sum = 0;
        for (Note n : store.values()) {
            sum += categoryWeight(n.getCategory()) + n.getPriority() * 10;
        }
        return sum;
    }
}
