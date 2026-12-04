/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

package app.passwordsforbrave.android.ui;

import app.passwordsforbrave.android.util.InsetsSupport;

import android.app.Activity;
import android.os.Bundle;
import android.text.InputType;
import android.view.WindowManager;
import android.widget.EditText;
import android.widget.Toast;

import app.passwordsforbrave.android.R;
import app.passwordsforbrave.android.util.BiometricGate;
import app.passwordsforbrave.android.vault.VaultBridge;
import app.passwordsforbrave.android.vault.VaultEntry;

public class EditEntryActivity extends Activity {
  public static final String EXTRA_PRIMARY_KEY = "primary_key";

  private EditText mOrigin;
  private EditText mUsername;
  private EditText mPassword;
  private boolean mPasswordVisible;
  private EditText mNote;
  private long mPrimaryKey = -1;

  @Override
  protected void onCreate(Bundle savedInstanceState) {
    super.onCreate(savedInstanceState);
    getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE);
    setContentView(R.layout.edit_activity);
    InsetsSupport.apply(this);

    mPrimaryKey = getIntent().getLongExtra(EXTRA_PRIMARY_KEY, -1);

    mOrigin = findViewById(R.id.origin);
    mUsername = findViewById(R.id.username);
    mPassword = findViewById(R.id.password);
    mNote = findViewById(R.id.note);

    findViewById(R.id.btn_show).setOnClickListener(v -> {
      mPasswordVisible = !mPasswordVisible;
      mPassword.setInputType(mPasswordVisible
                      ? (InputType.TYPE_CLASS_TEXT
                              | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD)
                      : (InputType.TYPE_CLASS_TEXT
                              | InputType.TYPE_TEXT_VARIATION_PASSWORD));
      mPassword.setTypeface(android.graphics.Typeface.MONOSPACE);
      mPassword.setSelection(mPassword.getText().length());
    });

    findViewById(R.id.btn_save).setOnClickListener(v -> save());
    findViewById(R.id.btn_delete).setOnClickListener(v -> {
      if (mPrimaryKey != -1) {
        VaultBridge.remove(mPrimaryKey);
      }
      finish();
    });

    if (mPrimaryKey == -1) {
      findViewById(R.id.btn_delete).setEnabled(false);
    } else {
      // Revealing an existing credential requires an unlock session.
      if (VaultBridge.hasUnlockSession()) {
        load();
      } else {
        BiometricGate.unlock(this, new BiometricGate.Callback() {
          @Override
          public void onUnlocked() {
            load();
          }

          @Override
          public void onFailed(String message) {
            Toast.makeText(EditEntryActivity.this, R.string.unlock_failed,
                    Toast.LENGTH_SHORT).show();
            finish();
          }
        });
      }
    }
  }


  @Override
  protected void onActivityResult(int requestCode, int resultCode,
                                  android.content.Intent data) {
    super.onActivityResult(requestCode, resultCode, data);
    BiometricGate.handleResult(this, requestCode, resultCode,
        new BiometricGate.Callback() {
          @Override
          public void onUnlocked() {
            load();
          }

          @Override
          public void onFailed(String message) {
            Toast.makeText(EditEntryActivity.this, R.string.unlock_failed,
                    Toast.LENGTH_SHORT).show();
            finish();
          }
        });
  }

  private void load() {
    for (VaultEntry entry : VaultBridge.list()) {
      if (entry.primaryKey == mPrimaryKey) {
        mOrigin.setText(entry.url);
        mUsername.setText(entry.username);
        mPassword.setText(entry.password);
        mNote.setText(entry.note);
        return;
      }
    }
    finish();
  }

  private void save() {
    String origin = mOrigin.getText().toString().trim();
    if (origin.isEmpty() || mPassword.getText().length() == 0) {
      Toast.makeText(this, R.string.field_origin, Toast.LENGTH_SHORT).show();
      return;
    }
    if (!origin.contains("://")) {
      origin = "https://" + origin;
    }
    VaultEntry entry = new VaultEntry();
    entry.primaryKey = mPrimaryKey;
    entry.url = origin;
    entry.username = mUsername.getText().toString();
    entry.password = mPassword.getText().toString();
    entry.note = mNote.getText().toString();
    boolean ok = mPrimaryKey == -1 ? VaultBridge.add(entry)
                                   : VaultBridge.update(entry);
    if (ok) {
      finish();
    } else {
      Toast.makeText(this, R.string.save, Toast.LENGTH_SHORT).show();
    }
  }
}
