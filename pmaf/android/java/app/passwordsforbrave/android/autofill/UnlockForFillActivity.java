/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v.2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

package app.passwordsforbrave.android.autofill;

import android.app.Activity;
import android.os.Bundle;
import android.view.WindowManager;

import app.passwordsforbrave.android.util.BiometricGate;
import app.passwordsforbrave.android.vault.VaultBridge;

/**
 * Transparent activity launched from FillResponse.setAuthentication: gates
 * the first fill of a session behind biometric / device-credential unlock.
 * On success the autofill framework re-issues the fill request and this time
 * datasets are returned.
 */
public class UnlockForFillActivity extends Activity {
  @Override
  protected void onCreate(Bundle savedInstanceState) {
    super.onCreate(savedInstanceState);
    getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE);
    if (VaultBridge.hasUnlockSession()) {
      setResult(RESULT_OK);
      finish();
      return;
    }
    setFinishOnTouchOutside(false);
    BiometricGate.unlock(this, new BiometricGate.Callback() {
      @Override
      public void onUnlocked() {
        setResult(RESULT_OK);
        finish();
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
                                  android.content.Intent data) {
    super.onActivityResult(requestCode, resultCode, data);
    BiometricGate.handleResult(this, requestCode, resultCode,
        new BiometricGate.Callback() {
          @Override
          public void onUnlocked() {
            setResult(RESULT_OK);
            finish();
          }

          @Override
          public void onFailed(String message) {
            setResult(RESULT_CANCELED);
            finish();
          }
        });
  }
}
