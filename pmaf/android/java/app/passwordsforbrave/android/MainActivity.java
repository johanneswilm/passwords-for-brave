/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

package app.passwordsforbrave.android;

import app.passwordsforbrave.android.util.InsetsSupport;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.provider.Settings;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.TextView;

import app.passwordsforbrave.android.sync.SyncBridge;
import app.passwordsforbrave.android.ui.OnboardingActivity;
import app.passwordsforbrave.android.ui.PasswordListActivity;
import app.passwordsforbrave.android.ui.PairingActivity;
import app.passwordsforbrave.android.vault.VaultBridge;
import app.passwordsforbrave.android.vault.VaultCsvImporter;

public class MainActivity extends Activity {
  private static final int REQUEST_IMPORT_CSV = 5501;

  @Override
  protected void onCreate(Bundle savedInstanceState) {
    super.onCreate(savedInstanceState);
    getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE);

    boolean seenIntro = getSharedPreferences("pmaf", MODE_PRIVATE)
                                .getBoolean("intro_seen", false);
    if (!seenIntro) {
      startActivity(new Intent(this, OnboardingActivity.class));
      finish();
      return;
    }

    setContentView(R.layout.main_activity);
    InsetsSupport.apply(this);

    Button passwords = findViewById(R.id.btn_passwords);
    passwords.setOnClickListener(
            v -> startActivity(new Intent(this, PasswordListActivity.class)));

    Button pair = findViewById(R.id.btn_pair);
    pair.setOnClickListener(
            v -> startActivity(new Intent(this, PairingActivity.class)));

    Button autofill = findViewById(R.id.btn_autofill);
    autofill.setOnClickListener(v -> {
      Intent intent = new Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE);
      intent.setData(Uri.parse("package:" + getPackageName()));
      startActivity(intent);
    });

    // Android 14+ routes password saves through Credential Manager, whose
    // provider is chosen in the "Passwords & accounts" preference screen.
    Button credentials = findViewById(R.id.btn_credential_provider);
    credentials.setOnClickListener(v -> {
      Intent intent = new Intent("com.android.credentialmanager.CREDENTIAL_PROVIDER");
      if (intent.resolveActivity(getPackageManager()) == null) {
        intent = new Intent(Settings.ACTION_SECURITY_SETTINGS);
      }
      try {
        startActivity(intent);
      } catch (android.content.ActivityNotFoundException e) {
        startActivity(new Intent(Settings.ACTION_SECURITY_SETTINGS));
      }
    });

    // Development convenience: forward a --es seed_words extra to pairing.
    String seedExtra = getIntent().getStringExtra("seed_words");
    if (seedExtra != null && !seedExtra.isEmpty()) {
      Intent pairIntent = new Intent(this, PairingActivity.class);
      pairIntent.putExtra("seed_words", seedExtra);
      startActivity(pairIntent);
    }

    Button importButton = findViewById(R.id.btn_import);
    importButton.setOnClickListener(v -> {
      Intent pick = new Intent(Intent.ACTION_OPEN_DOCUMENT);
      pick.addCategory(Intent.CATEGORY_OPENABLE);
      pick.setType("*/*");
      pick.putExtra(Intent.EXTRA_MIME_TYPES,
              new String[] {"text/csv", "text/comma-separated-values",
                      "text/plain", "application/csv"});
      try {
        startActivityForResult(pick, REQUEST_IMPORT_CSV);
      } catch (android.content.ActivityNotFoundException e) {
        // No file manager to pick a CSV from.
      }
    });

    rejoinChainInBackground();
  }

  /** Restarts sync with the stored chain seed after app start. */
  private void rejoinChainInBackground() {
    VaultBridge.init(this);
    if (!VaultBridge.isReady() || !SyncBridge.hasSeed()) {
      return;
    }
    new Thread(
            () -> {
              String seed = SyncBridge.loadSeed();
              if (seed != null && !seed.isEmpty()) {
                SyncBridge.joinChain(seed);
              }
            })
            .start();
  }

  @Override
  protected void onResume() {
    super.onResume();
    TextView status = findViewById(R.id.seed_status);
    if (status != null) {
      status.setText(SyncBridge.hasSeed() ? R.string.seed_status_joined
                                          : R.string.seed_status_none);
    }
  }

  @Override
  protected void onActivityResult(int requestCode, int resultCode,
                                  Intent data) {
    super.onActivityResult(requestCode, resultCode, data);
    if (requestCode == REQUEST_IMPORT_CSV && resultCode == RESULT_OK
            && data != null && data.getData() != null) {
      VaultBridge.init(this);
      VaultCsvImporter.importCsv(this, data.getData(), (imported, total) ->
              runOnUiThread(() -> android.widget.Toast.makeText(
                      this,
                      getString(R.string.import_done, imported, total),
                      android.widget.Toast.LENGTH_LONG)
                      .show()));
    }
  }
}
