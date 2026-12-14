package com.autoreverse.obfsim;

import android.app.Activity;
import android.os.Bundle;
import android.widget.TextView;

public class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_main);
        a inv = new a("INV-2026", 1000);
        TextView tv = (TextView) findViewById(R.id.tv_total);
        tv.setText(inv.b(20));
    }
}
