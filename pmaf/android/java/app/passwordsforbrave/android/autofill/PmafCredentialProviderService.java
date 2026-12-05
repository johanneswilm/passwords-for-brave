/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

package app.passwordsforbrave.android.autofill;

import android.app.PendingIntent;
import android.content.Intent;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.OutcomeReceiver;

import androidx.credentials.PasswordCredential;
import androidx.credentials.exceptions.ClearCredentialException;
import androidx.credentials.exceptions.ClearCredentialUnknownException;
import androidx.credentials.exceptions.CreateCredentialException;
import androidx.credentials.exceptions.CreateCredentialUnknownException;
import androidx.credentials.exceptions.GetCredentialException;
import androidx.credentials.exceptions.GetCredentialUnknownException;
import androidx.credentials.provider.BeginCreateCredentialRequest;
import androidx.credentials.provider.BeginCreateCredentialResponse;
import androidx.credentials.provider.BeginGetCredentialRequest;
import androidx.credentials.provider.BeginGetCredentialOption;
import androidx.credentials.provider.BeginGetCredentialResponse;
import androidx.credentials.provider.BeginGetPasswordOption;
import androidx.credentials.provider.CallingAppInfo;
import androidx.credentials.provider.CreateEntry;
import androidx.credentials.provider.CredentialEntry;
import androidx.credentials.provider.PasswordCredentialEntry;
import androidx.credentials.provider.PendingIntentHandler;
import androidx.credentials.provider.ProviderClearCredentialStateRequest;
import androidx.credentials.provider.ProviderCreateCredentialRequest;

import org.chromium.base.Log;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import app.passwordsforbrave.android.R;
import app.passwordsforbrave.android.vault.VaultBridge;
import app.passwordsforbrave.android.vault.VaultEntry;

/**
 * Credential Manager provider backed by the local vault.
 *
 * <p>Android 14+ routes password saving (and, on 15+, the credential picker)
 * to the registered {@code CredentialProviderService} rather than to an
 * {@link android.service.autofill.AutofillService} save callback. This
 * service lists matching passwords for get requests, offers a create entry
 * that opens the save confirmation, and handles state clearing.
 *
 * <p>Secrets never leave the service: entries carry a PendingIntent into
 * {@link CredentialAuthActivity}, which verifies the system-filled request
 * and requires a device-credential unlock before returning the credential.
 */
public class PmafCredentialProviderService
        extends androidx.credentials.provider.CredentialProviderService {
  private static final String TAG = "PmafCredPvd";
  private static final int MAX_ENTRIES = 20;
  private static final int CREATE_REQUEST_CODE = 2;

  private final ExecutorService mExecutor =
          Executors.newSingleThreadExecutor();

  @Override
  public void onBeginGetCredentialRequest(
          BeginGetCredentialRequest request,
          CancellationSignal cancellationSignal,
          OutcomeReceiver<BeginGetCredentialResponse,
                  GetCredentialException> callback) {
    mExecutor.execute(() -> {
      try {
        if (cancellationSignal.isCanceled()) {
          return;
        }
        BeginGetCredentialResponse.Builder builder =
                new BeginGetCredentialResponse.Builder();
        builder.setCredentialEntries(collectEntries(request));
        callback.onResult(builder.build());
      } catch (RuntimeException e) {
        Log.w(TAG, "beginGet failed", e);
        callback.onError(
                new GetCredentialUnknownException("vault read failed"));
      }
    });
  }

  private List<CredentialEntry> collectEntries(BeginGetCredentialRequest req) {
    List<CredentialEntry> entries = new ArrayList<>();
    BeginGetPasswordOption passwordOption = passwordOptionOf(req);
    String origin = verifiedOrigin(this, req.getCallingAppInfo());
    String realm = realmOf(origin);
    if (passwordOption == null || realm == null) {
      return entries;
    }
    for (VaultEntry entry : VaultBridge.queryByOrigin(realm, true)) {
      if (entries.size() >= MAX_ENTRIES) {
        break;
      }
      if (isAndroidRealmForOtherPackage(entry, origin)) {
        continue;
      }
      CharSequence label = entry.username.isEmpty()
              ? entry.displayOrigin()
              : entry.username;
      PendingIntent pending = credentialIntent(entry);
      if (pending == null) {
        continue;
      }
      entries.add(new PasswordCredentialEntry.Builder(
                          this, label, pending, passwordOption)
                          .setDisplayName(label)
                          .setAutoSelectAllowed(false)
                          .build());
    }
    return entries;
  }

  private static BeginGetPasswordOption passwordOptionOf(
          BeginGetCredentialRequest request) {
    for (BeginGetCredentialOption option
            : request.getBeginGetCredentialOptions()) {
      if (option instanceof BeginGetPasswordOption) {
        return (BeginGetPasswordOption) option;
      }
    }
    return null;
  }

  /**
   * A {@code android://} credential belongs to its own app; a browser asking
   * for https origins must not receive it.
   */
  private static boolean isAndroidRealmForOtherPackage(VaultEntry entry,
                                                       String origin) {
    return (origin.startsWith("https://") || origin.startsWith("http://"))
            && entry.signonRealm.startsWith("android://");
  }

  private PendingIntent credentialIntent(VaultEntry entry) {
    Intent intent = new Intent(this, CredentialAuthActivity.class);
    intent.setAction(CredentialAuthActivity.ACTION_GET);
    intent.putExtra(CredentialAuthActivity.EXTRA_PRIMARY_KEY,
            entry.primaryKey);
    return PendingIntent.getActivity(this, (int) entry.primaryKey, intent,
            PendingIntent.FLAG_MUTABLE
                    | PendingIntent.FLAG_UPDATE_CURRENT);
  }

  @Override
  public void onBeginCreateCredentialRequest(
          BeginCreateCredentialRequest request,
          CancellationSignal cancellationSignal,
          OutcomeReceiver<BeginCreateCredentialResponse,
                  CreateCredentialException> callback) {
    mExecutor.execute(() -> {
      try {
        if (cancellationSignal.isCanceled()) {
          return;
        }
        BeginCreateCredentialResponse.Builder builder =
                new BeginCreateCredentialResponse.Builder();
        if (PasswordCredential.TYPE_PASSWORD_CREDENTIAL.equals(
                    request.getType())
                && verifiedOrigin(this, request.getCallingAppInfo()) != null) {
          Intent intent = new Intent(this, CredentialAuthActivity.class);
          intent.setAction(CredentialAuthActivity.ACTION_CREATE);
          PendingIntent pending = PendingIntent.getActivity(
                  this, CREATE_REQUEST_CODE, intent,
                  PendingIntent.FLAG_MUTABLE
                          | PendingIntent.FLAG_UPDATE_CURRENT);
          builder.addCreateEntry(new CreateEntry.Builder(
                          getString(R.string.credential_create_label),
                          pending)
                          .setDescription(
                                  getString(R.string.credential_create_desc))
                          .setAutoSelectAllowed(false)
                          .build());
        }
        callback.onResult(builder.build());
      } catch (RuntimeException e) {
        Log.w(TAG, "beginCreate failed", e);
        callback.onError(new CreateCredentialUnknownException(
                "cannot prepare save"));
      }
    });
  }

  @Override
  public void onClearCredentialStateRequest(
          ProviderClearCredentialStateRequest request,
          CancellationSignal cancellationSignal,
          OutcomeReceiver<Void, ClearCredentialException> callback) {
    mExecutor.execute(() -> {
      // The vault is a per-user store, not an app-bound credential set;
      // honoring the signal means clearing it.
      try {
        VaultBridge.resetVault();
        callback.onResult(null);
      } catch (RuntimeException e) {
        callback.onError(
                new ClearCredentialUnknownException("vault reset failed"));
      }
    });
  }

  /**
   * Returns the browser-supplied web origin only when the caller's signing
   * certificate is on our bundled privileged allowlist. Any non-browser
   * caller (or an unlisted package) is rejected with {@code null}.
   */
  static String verifiedOrigin(android.content.Context ctx,
                               CallingAppInfo info) {
    return verifiedOrigin(info, getAllowlist(ctx));
  }

  static String verifiedOrigin(CallingAppInfo info, String allowlist) {
    if (info == null || !info.isOriginPopulated() || allowlist == null) {
      return null;
    }
    try {
      String origin = info.getOrigin(allowlist);
      return origin == null || origin.isEmpty() ? null : origin;
    } catch (RuntimeException e) {
      return null;
    }
  }

  private static volatile String sAllowlist;

  static synchronized String getAllowlist(android.content.Context ctx) {
    if (sAllowlist == null) {
      sAllowlist = loadAllowlist(ctx);
    }
    return sAllowlist.isEmpty() ? null : sAllowlist;
  }

  private static String loadAllowlist(android.content.Context ctx) {
    try (java.io.InputStream in = ctx.getResources().openRawResource(
                 R.raw.credentials_privileged_allowlist)) {
      java.io.ByteArrayOutputStream buf = new java.io.ByteArrayOutputStream();
      byte[] chunk = new byte[4096];
      int n;
      while ((n = in.read(chunk)) > 0) {
        buf.write(chunk, 0, n);
      }
      return buf.toString("UTF-8");
    } catch (java.io.IOException e) {
      Log.w(TAG, "allowlist load failed", e);
      return "";
    }
  }

  /** Maps a request origin onto a vault lookup key (host or android realm). */
  static String realmOf(String origin) {
    if (origin == null || origin.isEmpty()) {
      return null;
    }
    if (origin.startsWith("android://")) {
      return origin;
    }
    if (origin.contains("://")) {
      try {
        java.net.URI uri = java.net.URI.create(origin);
        return uri.getHost();
      } catch (IllegalArgumentException e) {
        return null;
      }
    }
    return origin;
  }

  /** Reads the id/password pair from a create request's credential data. */
  static PasswordCredential candidateOf(
          ProviderCreateCredentialRequest request) {
    if (request == null || request.getCallingRequest() == null) {
      return null;
    }
    Bundle data = request.getCallingRequest().getCredentialData();
    if (data == null) {
      return null;
    }
    String id = data.getString(PasswordCredential.BUNDLE_KEY_ID);
    String password = data.getString(PasswordCredential.BUNDLE_KEY_PASSWORD);
    if (id == null) {
      id = candidateUsername(request);
    }
    if (id == null || password == null || password.isEmpty()) {
      return null;
    }
    return new PasswordCredential(id, password);
  }

  /** Username hint the RP supplied in the picker, if any. */
  static String candidateUsername(ProviderCreateCredentialRequest request) {
    if (request == null || request.getCallingRequest() == null
            || request.getCallingRequest().getDisplayInfo() == null) {
      return null;
    }
    CharSequence userId =
            request.getCallingRequest().getDisplayInfo().getUserId();
    return userId == null || userId.length() == 0 ? null : userId.toString();
  }

  /** Ensures the framework embedded the provider request into the Intent. */
  static boolean hasRequest(Intent intent, String action) {
    if (CredentialAuthActivity.ACTION_GET.equals(action)) {
      return PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)
              != null;
    }
    if (CredentialAuthActivity.ACTION_CREATE.equals(action)) {
      return PendingIntentHandler.retrieveProviderCreateCredentialRequest(
                     intent)
              != null;
    }
    return false;
  }
}
