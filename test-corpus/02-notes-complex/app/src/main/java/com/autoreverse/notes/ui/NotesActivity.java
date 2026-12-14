package com.autoreverse.notes.ui;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;
import com.autoreverse.notes.R;
import com.autoreverse.notes.data.NoteRepository;
import com.autoreverse.notes.model.Note;

public class NotesActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_notes);
        NoteRepository repo = new NoteRepository();
        repo.put(new Note(1, "work", "Architecture Review", 3));
        TextView summary = (TextView) findViewById(R.id.tv_notes_summary);
        summary.setText(getString(R.string.app_name) + ": " + repo.totalWeightedScore());
    }
}
