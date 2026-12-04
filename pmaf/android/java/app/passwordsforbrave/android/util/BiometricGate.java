/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

package app.passwordsforbrave.android.util;

import android.app.Activity;
import android.app.KeyguardManager;
import android.content.Context;
import android.content.Intent;

import app.passwordsforbrave.android.vault.VaultBridge;

/**
 * Device-credential gate before revealing or filling secrets. Uses the
 * platform's confirm-device-credential flow (PIN/pattern/password or whatever
 * gates the lock screen); this is the most portable option and needs no
 * AndroidX or biometric hardware.
 */
public final class BiometricGate {
  public interface Callback {
    void onUnlocked();

    void onFailed(String message);
  }

  // Activity request code; the calling Activity must route onActivityResult
  // here (see handleResult) and then call onUnlocked.
  public static final int REQUEST_CODE = 4711;

  private BiometricGate() {}

  /** Whether a device credential exists that we should verify first. */
  public static boolean requiresCredential(Activity activity) {
    KeyguardManager keyguard = (KeyguardManager)
            activity.getSystemService(Context.KEYGUARD_SERVICE);
    return keyguard != null && keyguard.isDeviceSecure();
  }

  public static void unlock(Activity activity, Callback callback) {
    KeyguardManager keyguard = (KeyguardManager)
            activity.getSystemService(Context.KEYGUARD_SERVICE);
    if (keyguard == null || !keyguard.isDeviceSecure()) {
      // No device credential configured: nothing to verify.
      VaultBridge.markUnlocked();
      callback.onUnlocked();
      return;
    }
    // createConfirmDeviceCredentialIntent is API 21+ and works across OEMs.
    Intent intent = keyguard.createConfirmDeviceCredentialIntent(
            activity.getString(app.passwordsforbrave.android.R.string.unlock),
            activity.getString(
                    app.passwordsforbrave.android.R.string.vault_locked));
    if (intent == null) {
      VaultBridge.markUnlocked();
      callback.onUnlocked();
      return;
    }
    activity.startActivityForResult(intent, REQUEST_CODE);
  }

  /** Call from onActivityResult; returns true if the result was ours. */
  public static boolean handleResult(Activity activity,
                                     int requestCode,
                                     int resultCode,
                                     Callback callback) {
    if (requestCode != REQUEST_CODE) {
      return false;
    }
    if (resultCode == Activity.RESULT_OK) {
      VaultBridge.markUnlocked();
      callback.onUnlocked();
    } else {
      callback.onFailed("");
    }
    return true;
  }
}
