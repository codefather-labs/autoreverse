package com.autoreverse.notes.sync;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

public class SyncReceiver extends BroadcastReceiver {
    private static int receivedCount = 0;

    @Override
    public void onReceive(Context context, Intent intent) {
        receivedCount++;
    }

    public static int getReceivedCount() {
        return receivedCount;
    }
}
