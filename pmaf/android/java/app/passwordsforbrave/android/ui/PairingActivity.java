/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

package app.passwordsforbrave.android.ui;

import app.passwordsforbrave.android.util.InsetsSupport;

import android.app.Activity;
import android.os.Bundle;
import android.view.WindowManager;
import android.widget.EditText;
import android.widget.Toast;

import app.passwordsforbrave.android.R;
import app.passwordsforbrave.android.sync.SyncBridge;

public class PairingActivity extends Activity {
  @Override
  protected void onCreate(Bundle savedInstanceState) {
    super.onCreate(savedInstanceState);
    getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE);
    setContentView(R.layout.pairing_activity);
    InsetsSupport.apply(this);

    EditText words = findViewById(R.id.seed_words);
    // Development convenience: `am start --es seed_words "..."` pre-fills the
    // field (the user still confirms by tapping Join).
    String prefill = getIntent().getStringExtra("seed_words");
    if (prefill != null && !prefill.isEmpty()) {
      words.setText(prefill);
    }
    if (SyncBridge.hasSeed()) {
      words.setEnabled(false);
    }

    findViewById(R.id.btn_join).setOnClickListener(v -> {
      String seedWords = words.getText().toString();
      int count = SyncBridge.wordCount(seedWords);
      if (count != 24 && count != 25) {
        Toast.makeText(this, R.string.pairing_hint, Toast.LENGTH_LONG).show();
        return;
      }
      if (!SyncBridge.saveSeed(seedWords)) {
        Toast.makeText(this, R.string.seed_status_join_failed, Toast.LENGTH_LONG)
                .show();
        return;
      }
      words.setEnabled(false);
      Toast.makeText(this, R.string.seed_status_joining, Toast.LENGTH_LONG)
              .show();
      // Joining blocks on the sync engine; never on the UI thread.
      new Thread(() -> {
        final boolean joined = SyncBridge.joinChain(seedWords);
        runOnUiThread(() -> Toast.makeText(this,
                joined ? R.string.seed_status_joined
                       : R.string.seed_status_join_failed,
                Toast.LENGTH_LONG)
                .show());
      }).start();
    });
  }
}
