/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

package app.passwordsforbrave.android.autofill;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.view.WindowManager;
import android.widget.Toast;

import androidx.credentials.CreatePasswordResponse;
import androidx.credentials.GetCredentialResponse;
import androidx.credentials.PasswordCredential;
import androidx.credentials.exceptions.GetCredentialCancellationException;
import androidx.credentials.provider.PendingIntentHandler;
import androidx.credentials.provider.ProviderCreateCredentialRequest;
import androidx.credentials.provider.ProviderGetCredentialRequest;

import org.chromium.base.Log;

import app.passwordsforbrave.android.R;
import app.passwordsforbrave.android.util.BiometricGate;
import app.passwordsforbrave.android.vault.VaultBridge;
import app.passwordsforbrave.android.vault.VaultEntry;

/**
 * Completes Credential Manager get/create requests. Launched solely through
 * a PendingIntent minted by {@link PmafCredentialProviderService}; the
 * activity is not exported, and it only answers when the system-filled
 * {@link ProviderGetCredentialRequest} / {@link ProviderCreateCredentialRequest}
 * is present. Always finishes with either a response set on the Intent or a
 * cancellation, never leaving the picker hanging.
 */
public class CredentialAuthActivity extends Activity {
  public static final String ACTION_GET = "app.passwordsforbrave.GET";
  public static final String ACTION_CREATE = "app.passwordsforbrave.CREATE";

  public static final String EXTRA_PRIMARY_KEY = "primary_key";

  private static final String TAG = "PmafCredAuth";
  private static final String STATE_UNLOCK_PENDING = "unlock_pending";

  private long mPrimaryKey = -1;
  private String mAction;
  private boolean mUnlockPending;

  @Override
  protected void onCreate(Bundle savedInstanceState) {
    super.onCreate(savedInstanceState);
    getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE);
    mAction = getIntent().getAction();
    mPrimaryKey = getIntent().getLongExtra(EXTRA_PRIMARY_KEY, -1);
    setFinishOnTouchOutside(false);
    if (!PmafCredentialProviderService.hasRequest(getIntent(), mAction)) {
      Log.w(TAG, "rejecting intent without a provider request");
      cancel();
      return;
    }
    if (VaultBridge.hasUnlockSession()) {
      respond();
      return;
    }
    // A configuration change (e.g. rotation) while the system credential UI
    // was up recreates us without delivering onActivityResult; re-issue the
    // unlock instead of failing the whole request.
    requestUnlock();
  }

  private void requestUnlock() {
    mUnlockPending = true;
    BiometricGate.unlock(this, mCallback);
  }

  private final BiometricGate.Callback mCallback = new BiometricGate.Callback() {
    @Override
    public void onUnlocked() {
      mUnlockPending = false;
      respond();
    }

    @Override
    public void onFailed(String message) {
      mUnlockPending = false;
      cancel();
    }
  };

  @Override
  protected void onSaveInstanceState(Bundle outState) {
    super.onSaveInstanceState(outState);
    outState.putBoolean(STATE_UNLOCK_PENDING, mUnlockPending);
  }

  @Override
  protected void onActivityResult(int requestCode, int resultCode,
                                  Intent data) {
    super.onActivityResult(requestCode, resultCode, data);
    BiometricGate.handleResult(this, requestCode, resultCode, mCallback);
  }

  private void respond() {
    try {
      if (ACTION_GET.equals(mAction)) {
        respondGet();
      } else if (ACTION_CREATE.equals(mAction)) {
        respondCreate();
      } else {
        cancel();
      }
    } catch (RuntimeException e) {
      Log.w(TAG, "respond failed", e);
      cancel();
    }
  }

  private void respondGet() {
    ProviderGetCredentialRequest request =
            PendingIntentHandler.retrieveProviderGetCredentialRequest(
                    getIntent());
    if (request == null) {
      cancel();
      return;
    }
    VaultEntry entry = findEntry(mPrimaryKey);
    if (entry == null || entry.password == null || entry.password.isEmpty()) {
      cancel();
      return;
    }
    VaultBridge.touch(entry.primaryKey);
    GetCredentialResponse response = new GetCredentialResponse(
            new PasswordCredential(entry.username, entry.password));
    PendingIntentHandler.setGetCredentialResponse(
            getIntent(), response, request);
    setResult(RESULT_OK, getIntent());
    finish();
  }

  private void respondCreate() {
    ProviderCreateCredentialRequest request =
            PendingIntentHandler.retrieveProviderCreateCredentialRequest(
                    getIntent());
    if (request == null) {
      cancel();
      return;
    }
    String origin =
            PmafCredentialProviderService.verifiedOrigin(
                    this, request.getCallingAppInfo());
    PasswordCredential candidate =
            PmafCredentialProviderService.candidateOf(request);
    if (candidate == null || origin == null) {
      cancel();
      return;
    }
    String realm = PmafCredentialProviderService.realmOf(origin);
    String signonRealm = realm == null ? null
                                       : (realm.contains("://")
                                                  ? realm
                                                  : "https://" + realm);
    if (signonRealm == null) {
      cancel();
      return;
    }
    if (!store(signonRealm, candidate.getId(),
               candidate.getPassword())) {
      Toast.makeText(this, R.string.credential_save_failed,
              Toast.LENGTH_SHORT).show();
      cancel();
      return;
    }
    PendingIntentHandler.setCreateCredentialResponse(
            getIntent(), new CreatePasswordResponse());
    setResult(RESULT_OK, getIntent());
    finish();
  }

  /** Inserts or updates the credential for (signon_realm, username). */
  private boolean store(String signonRealm, String username,
                        String password) {
    long now = System.currentTimeMillis();
    VaultEntry existing = null;
    for (VaultEntry entry : VaultBridge.list()) {
      if (signonRealm.equals(entry.signonRealm)
              && username.equals(entry.username)) {
        existing = entry;
        break;
      }
    }
    if (existing != null) {
      existing.password = password;
      existing.modifiedMs = now;
      return VaultBridge.update(existing);
    }
    VaultEntry entry = new VaultEntry();
    entry.signonRealm = signonRealm;
    entry.url = signonRealm.startsWith("http") ? signonRealm : "";
    entry.username = username;
    entry.password = password;
    entry.createdMs = now;
    entry.modifiedMs = now;
    return VaultBridge.add(entry);
  }

  private static VaultEntry findEntry(long primaryKey) {
    for (VaultEntry entry : VaultBridge.list()) {
      if (entry.primaryKey == primaryKey) {
        return entry;
      }
    }
    return null;
  }

  private void cancel() {
    Intent intent = getIntent();
    if (ACTION_GET.equals(intent.getAction())) {
      PendingIntentHandler.setGetCredentialException(
              intent, new GetCredentialCancellationException());
    }
    setResult(RESULT_CANCELED, intent);
    finish();
  }
}
