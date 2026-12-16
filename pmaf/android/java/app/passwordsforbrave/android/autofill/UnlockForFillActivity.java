/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v.2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

package app.passwordsforbrave.android.autofill;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.service.autofill.Dataset;
import android.view.autofill.AutofillId;
import android.view.autofill.AutofillManager;
import android.view.autofill.AutofillValue;
import android.view.WindowManager;
import android.widget.RemoteViews;

import app.passwordsforbrave.android.R;
import app.passwordsforbrave.android.util.BiometricGate;
import app.passwordsforbrave.android.vault.VaultBridge;
import app.passwordsforbrave.android.vault.VaultEntry;

/**
 * Transparent activity launched from Dataset.setAuthentication: gates the
 * first fill of a session behind biometric / device-credential unlock, then
 * returns the populated Dataset in EXTRA_AUTHENTICATION_RESULT so the
 * framework fills the fields immediately.
 */
public class UnlockForFillActivity extends Activity {
  public static final String EXTRA_PRIMARY_KEY = "primary_key";
  public static final String EXTRA_USERNAME_ID = "username_id";
  public static final String EXTRA_EMAIL_ID = "email_id";
  public static final String EXTRA_PASSWORD_ID = "password_id";

  private long mPrimaryKey = -1;

  @Override
  protected void onCreate(Bundle savedInstanceState) {
    super.onCreate(savedInstanceState);
    getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE);
    mPrimaryKey = getIntent().getLongExtra(EXTRA_PRIMARY_KEY, -1);
    setFinishOnTouchOutside(false);
    if (VaultBridge.hasUnlockSession()) {
      completeFill();
      return;
    }
    BiometricGate.unlock(this, new BiometricGate.Callback() {
      @Override
      public void onUnlocked() {
        completeFill();
      }

      @Override
      public void onFailed(String message) {
        setResult(RESULT_CANCELED);
        finish();
      }
    });
  }

  @Override
  protected void onActivityResult(int requestCode, int resultCode,
                                  Intent data) {
    super.onActivityResult(requestCode, resultCode, data);
    BiometricGate.handleResult(this, requestCode, resultCode,
        new BiometricGate.Callback() {
          @Override
          public void onUnlocked() {
            completeFill();
          }

          @Override
          public void onFailed(String message) {
            setResult(RESULT_CANCELED);
            finish();
          }
        });
  }

  /**
   * Builds the dataset requested by the original fill response and hands it
   * back to the autofill framework. Without this payload, returning merely
   * RESULT_OK leaves Brave with an unlocked but empty selection.
   */
  private void completeFill() {
    VaultEntry entry = findEntry(mPrimaryKey);
    if (entry == null) {
      setResult(RESULT_CANCELED);
      finish();
      return;
    }
    RemoteViews presentation =
            new RemoteViews(getPackageName(), R.layout.autofill_item);
    presentation.setTextViewText(R.id.entry_title,
            entry.username.isEmpty() ? entry.displayOrigin()
                                     : entry.username);
    presentation.setTextViewText(R.id.entry_subtitle,
            entry.displayOrigin() + "  ••••••");
    Dataset.Builder dataset = new Dataset.Builder(presentation);
    boolean hasValues = false;
    AutofillId usernameId =
            getIntent().getParcelableExtra(EXTRA_USERNAME_ID);
    if (usernameId != null && !entry.username.isEmpty()) {
      dataset.setValue(usernameId, AutofillValue.forText(entry.username));
      hasValues = true;
    }
    AutofillId emailId = getIntent().getParcelableExtra(EXTRA_EMAIL_ID);
    if (emailId != null && entry.username.contains("@")) {
      dataset.setValue(emailId, AutofillValue.forText(entry.username));
      hasValues = true;
    }
    AutofillId passwordId =
            getIntent().getParcelableExtra(EXTRA_PASSWORD_ID);
    if (passwordId != null && entry.password != null
            && !entry.password.isEmpty()) {
      dataset.setValue(passwordId, AutofillValue.forText(entry.password));
      hasValues = true;
    }
    if (!hasValues) {
      setResult(RESULT_CANCELED);
      finish();
      return;
    }
    Intent result = new Intent();
    result.putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT,
            dataset.build());
    setResult(RESULT_OK, result);
    finish();
  }

  private static VaultEntry findEntry(long primaryKey) {
    for (VaultEntry entry : VaultBridge.list()) {
      if (entry.primaryKey == primaryKey) {
        return entry;
      }
    }
    return null;
  }
}
