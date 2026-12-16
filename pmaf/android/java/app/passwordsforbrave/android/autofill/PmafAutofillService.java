/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

package app.passwordsforbrave.android.autofill;

import android.app.PendingIntent;
import android.app.assist.AssistStructure;
import android.app.assist.AssistStructure.ViewNode;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;
import android.os.CancellationSignal;
import android.service.autofill.AutofillService;
import android.service.autofill.Dataset;
import android.service.autofill.FillCallback;
import android.service.autofill.FillContext;
import android.service.autofill.FillRequest;
import android.service.autofill.FillResponse;
import android.service.autofill.SaveCallback;
import android.service.autofill.SaveInfo;
import android.service.autofill.SaveRequest;
import android.util.Base64;
import android.view.View;
import android.view.autofill.AutofillId;
import android.view.autofill.AutofillValue;
import android.widget.RemoteViews;

import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import app.passwordsforbrave.android.R;
import app.passwordsforbrave.android.sync.SyncBridge;
import app.passwordsforbrave.android.vault.VaultBridge;
import app.passwordsforbrave.android.vault.VaultEntry;

/**
 * System-wide credential autofill backed by the local vault.
 *
 * <p>Structure follows BraveAutofillServiceImpl (brave-core PR #35567,
 * MPL-2.0) with the address logic replaced by credential matching: web
 * fields are matched by their real origin; native-app fields are matched
 * through on-device Digital Asset Links verification
 * ({@link AssetLinksVerifier}) instead of Google's affiliation service.
 *
 * <p>Capture is wired through SaveInfo: submitted forms (web and native
 * apps) are stored into the vault, which the sync engine commits to the
 * chain on the next cycle.
 */
public class PmafAutofillService extends AutofillService {
  private static final int MAX_DATASETS = 10;

  @Override
  public void onFillRequest(FillRequest request,
                            CancellationSignal cancellationSignal,
                            FillCallback callback) {
    List<FillContext> contexts = request.getFillContexts();
    if (contexts.isEmpty()) {
      callback.onSuccess(null);
      return;
    }
    AssistStructure structure =
            contexts.get(contexts.size() - 1).getStructure();
    if (structure == null || structure.getWindowNodeCount() == 0) {
      callback.onSuccess(null);
      return;
    }
    String requestingPackage =
            structure.getActivityComponent().getPackageName();
    if (getPackageName().equalsIgnoreCase(requestingPackage)) {
      callback.onSuccess(null);
      return;
    }

    Map<AutofillId, ViewNode> nodesMap = new java.util.HashMap<>();
    Map<String, AutofillId> fields =
            PmafViewStructureParser.findCredentialFields(structure, nodesMap);
    if (fields.isEmpty()) {
      callback.onSuccess(null);
      return;
    }
    ViewNode focusedNode =
            PmafViewStructureParser.findFocusedNode(structure);
    fields = PmafViewStructureParser.restrictToFocusedOrigin(
            fields, nodesMap, focusedNode);
    if (!PmafViewStructureParser.isLoginForm(fields)) {
      callback.onSuccess(null);
      return;
    }

    String webDomain = focusedNode != null ? focusedNode.getWebDomain() : null;
    List<String> candidateHosts =
            resolveHosts(webDomain, requestingPackage);
    if (candidateHosts.isEmpty()) {
      // Nothing to match against (e.g. an app whose realm cannot be
      // computed); submitted forms can still be saved via the save chip.
      SaveInfo saveInfo = buildSaveInfo(fields);
      callback.onSuccess(saveInfo != null
                        ? new FillResponse.Builder()
                                  .setSaveInfo(saveInfo)
                                  .build()
                        : null);
      return;
    }

    List<VaultEntry> matches = new ArrayList<>();
    for (String host : candidateHosts) {
      for (VaultEntry entry : VaultBridge.queryByOrigin(host, true)) {
        if (!containsEntry(matches, entry)) {
          matches.add(entry);
        }
      }
    }

    FillResponse.Builder response = new FillResponse.Builder();
    boolean sessionUnlocked = VaultBridge.hasUnlockSession();

    if (cancellationSignal.isCanceled()) {
      callback.onSuccess(null);
      return;
    }

    boolean added = false;
    SaveInfo saveInfo = buildSaveInfo(fields);
    for (int i = 0; i < Math.min(matches.size(), MAX_DATASETS); i++) {
      Dataset dataset =
              buildDataset(matches.get(i), fields, nodesMap,
                      !sessionUnlocked);
      if (dataset != null) {
        response.addDataset(dataset);
        added = true;
      }
    }
    if (!added) {
      // No matching credentials: still register a save so submitted
      // logins land in the vault.
      if (saveInfo != null) {
        callback.onSuccess(new FillResponse.Builder()
                                   .setSaveInfo(saveInfo)
                                   .build());
      } else {
        callback.onSuccess(null);
      }
      return;
    }
    if (saveInfo != null) {
      response.setSaveInfo(saveInfo);
    }
    callback.onSuccess(response.build());
  }

  @Override
  public void onSaveRequest(SaveRequest request, SaveCallback callback) {
    List<FillContext> contexts = request.getFillContexts();
    if (contexts.isEmpty()) {
      reportSaveError(callback, "no form context");
      return;
    }
    AssistStructure structure =
            contexts.get(contexts.size() - 1).getStructure();
    if (structure == null || structure.getWindowNodeCount() == 0) {
      reportSaveError(callback, "no form structure");
      return;
    }
    String requestingPackage =
            structure.getActivityComponent().getPackageName();
    Map<AutofillId, ViewNode> nodesMap = new java.util.HashMap<>();
    Map<String, AutofillId> fields =
            PmafViewStructureParser.findCredentialFields(structure, nodesMap);
    AutofillId userField = fields.get(View.AUTOFILL_HINT_USERNAME);
    if (userField == null) {
      userField = fields.get(View.AUTOFILL_HINT_EMAIL_ADDRESS);
    }
    AutofillId passField = fields.get(View.AUTOFILL_HINT_PASSWORD);
    if (userField == null || passField == null) {
      reportSaveError(callback, "username and password fields required");
      return;
    }
    String username = textOf(nodesMap.get(userField));
    String password = textOf(nodesMap.get(passField));
    if (password.isEmpty()) {
      reportSaveError(callback, "empty password");
      return;
    }
    String realm = realmFor(structure, requestingPackage);
    if (realm == null) {
      reportSaveError(callback, "cannot determine credential origin");
      return;
    }

    long now = System.currentTimeMillis();
    VaultEntry existing = null;
    for (VaultEntry entry : VaultBridge.list()) {
      if (realm.equals(entry.signonRealm) && username.equals(entry.username)) {
        existing = entry;
        break;
      }
    }
    boolean ok;
    if (existing != null) {
      existing.password = password;
      existing.modifiedMs = now;
      ok = VaultBridge.update(existing);
    } else {
      VaultEntry entry = new VaultEntry();
      entry.signonRealm = realm;
      entry.url = realm.startsWith("http") ? realm : "";
      entry.username = username;
      entry.password = password;
      entry.createdMs = now;
      entry.modifiedMs = now;
      ok = VaultBridge.add(entry);
    }
    if (ok) {
      callback.onSuccess();
    } else {
      reportSaveError(callback, "vault write failed");
    }
  }

  // The legacy-bit branch trips lint's WrongConstant: the compile SDK only
  // knows the API 36 SAVE_DATA_TYPE_* values.
  @android.annotation.SuppressLint("WrongConstant")
  private static SaveInfo buildSaveInfo(Map<String, AutofillId> fields) {
    AutofillId userField = fields.get(View.AUTOFILL_HINT_USERNAME);
    if (userField == null) {
      userField = fields.get(View.AUTOFILL_HINT_EMAIL_ADDRESS);
    }
    AutofillId passField = fields.get(View.AUTOFILL_HINT_PASSWORD);
    if (userField == null || passField == null) {
      return null;
    }
    // API 36 renamed and renumbered SAVE_TYPE_* to SAVE_DATA_TYPE_*; older
    // runtimes (and the API the form UI actually interprets) use the legacy
    // bits, which the compile SDK no longer exposes by name.
    int type = Build.VERSION.SDK_INT >= 36
            ? SaveInfo.SAVE_DATA_TYPE_USERNAME
                    | SaveInfo.SAVE_DATA_TYPE_PASSWORD
            : 2 /* legacy SAVE_TYPE_USERNAME */
                    | 8 /* legacy SAVE_TYPE_PASSWORD */;
    return new SaveInfo.Builder(type, new AutofillId[] {userField, passField})
            .build();
  }

  private static void reportSaveError(SaveCallback callback, String message) {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      callback.onFailure(message);
      return;
    }
    // Pre-API 33 runtimes only have onError(String), which the API 36+
    // compile SDK has dropped from the class surface; reach it by name.
    try {
      callback.getClass()
              .getMethod("onError", String.class)
              .invoke(callback, message);
    } catch (ReflectiveOperationException e) {
      // Nothing actionable left.
    }
  }

  /**
   * Web forms get an https origin realm; native apps get Chrome's
   * `android://<cert-sha256>@<package>` realm so entries are shareable
   * with other Chrome/Brave clients.
   */
  private String realmFor(AssistStructure structure, String packageName) {
    String webDomain = null;
    for (int i = 0; i < structure.getWindowNodeCount() && webDomain == null;
         i++) {
      webDomain = findWebDomain(structure.getWindowNodeAt(i).getRootViewNode());
    }
    if (webDomain != null && !webDomain.isEmpty()) {
      return "https://" + webDomain;
    }
    if (packageName == null) {
      return null;
    }
    return appRealmForPackage(packageName);
  }

  /** Chrome's `android://<cert-sha256>@<package>` app realm. */
  private String appRealmForPackage(String packageName) {
    if (packageName == null) {
      return null;
    }
    try {
      PackageInfo info = getPackageManager().getPackageInfo(
              packageName, PackageManager.GET_SIGNING_CERTIFICATES);
      Signature[] signers = info.signingInfo.getApkContentsSigners();
      if (signers.length == 0) {
        return null;
      }
      MessageDigest digest = MessageDigest.getInstance("SHA-256");
      return "android://" + Base64.encodeToString(digest.digest(
                                         signers[0].toByteArray()),
                                         Base64.NO_WRAP)
              + "@" + packageName;
    } catch (Exception e) {
      return null;
    }
  }

  private static String findWebDomain(ViewNode node) {
    String domain = node.getWebDomain();
    if (domain != null && !domain.isEmpty()) {
      return domain;
    }
    for (int i = 0; i < node.getChildCount(); i++) {
      String child = findWebDomain(node.getChildAt(i));
      if (child != null) {
        return child;
      }
    }
    return null;
  }

  private static String textOf(ViewNode node) {
    if (node == null) {
      return "";
    }
    AutofillValue value = node.getAutofillValue();
    if (value != null && value.isText()) {
      // API 36 renamed getText() to getTextValue(); older runtimes (and the
      // compile SDK's own history) differ, so prefer the legacy name.
      try {
        Object text = value.getClass().getMethod("getText").invoke(value);
        return text != null ? text.toString() : "";
      } catch (ReflectiveOperationException e) {
        CharSequence text = value.getTextValue();
        return text != null ? text.toString() : "";
      }
    }
    CharSequence text = node.getText();
    return text != null ? text.toString() : "";
  }

  /**
   * Web fields carry their real origin; native apps get their own
   * `android://` realm plus any host an assetlinks delegation authorizes.
   */
  private List<String> resolveHosts(String webDomain,
                                    String requestingPackage) {
    List<String> hosts = new ArrayList<>();
    if (webDomain != null && !webDomain.isEmpty()) {
      hosts.add(webDomain);
      return hosts;
    }
    String ownRealm = appRealmForPackage(requestingPackage);
    if (ownRealm != null) {
      hosts.add(ownRealm);
    }
    Set<String> vaultHosts = new HashSet<>();
    for (VaultEntry entry : VaultBridge.list()) {
      vaultHosts.add(entry.displayOrigin());
    }
    for (String host : vaultHosts) {
      if (AssetLinksVerifier.isAppAuthorizedForDomain(
                  getApplicationContext(), requestingPackage, host)) {
        hosts.add(host);
      }
    }
    return hosts;
  }

  private static boolean containsEntry(List<VaultEntry> list, VaultEntry entry) {
    for (VaultEntry existing : list) {
      if (existing.primaryKey == entry.primaryKey) {
        return true;
      }
    }
    return false;
  }

  private Dataset buildDataset(VaultEntry entry, Map<String, AutofillId> fields,
                               Map<AutofillId, ViewNode> nodesMap,
                               boolean requireAuth) {
    RemoteViews presentation =
            new RemoteViews(getPackageName(), R.layout.autofill_item);
    presentation.setTextViewText(R.id.entry_title,
            entry.username.isEmpty() ? entry.displayOrigin()
                                     : entry.username);
    presentation.setTextViewText(R.id.entry_subtitle,
            entry.displayOrigin() + "  ••••••");
    Dataset.Builder dataset = new Dataset.Builder(presentation);
    boolean hasValues = false;

    AutofillId usernameField = fields.get(View.AUTOFILL_HINT_USERNAME);
    if (usernameField != null && !entry.username.isEmpty()) {
      AutofillValue value = textValue(nodesMap.get(usernameField),
              entry.username);
      if (value != null) {
        dataset.setValue(usernameField, value);
        hasValues = true;
      }
    }
    AutofillId emailField = fields.get(View.AUTOFILL_HINT_EMAIL_ADDRESS);
    if (emailField != null && entry.username.contains("@")) {
      AutofillValue value =
              textValue(nodesMap.get(emailField), entry.username);
      if (value != null) {
        dataset.setValue(emailField, value);
        hasValues = true;
      }
    }
    AutofillId passwordField = fields.get(View.AUTOFILL_HINT_PASSWORD);
    if (passwordField != null && !entry.password.isEmpty()) {
      AutofillValue value =
              textValue(nodesMap.get(passwordField), entry.password);
      if (value != null) {
        dataset.setValue(passwordField, value);
        hasValues = true;
      }
    }
    if (!hasValues) {
      return null;
    }
    if (requireAuth) {
      // Require biometric / device-credential unlock before the first fill of
      // a session. The authentication PendingIntent must be mutable (the
      // framework adds the autofill session arguments), and the activity
      // returns the fully populated Dataset on success.
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
        Intent intent = new Intent(this, UnlockForFillActivity.class);
        intent.putExtra(UnlockForFillActivity.EXTRA_PRIMARY_KEY,
                entry.primaryKey);
        if (usernameField != null) {
          intent.putExtra(UnlockForFillActivity.EXTRA_USERNAME_ID,
                  usernameField);
        }
        if (emailField != null) {
          intent.putExtra(UnlockForFillActivity.EXTRA_EMAIL_ID, emailField);
        }
        if (passwordField != null) {
          intent.putExtra(UnlockForFillActivity.EXTRA_PASSWORD_ID,
                  passwordField);
        }
        PendingIntent pendingIntent = PendingIntent.getActivity(
                this, (int) entry.primaryKey, intent,
                PendingIntent.FLAG_MUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        RemoteViews authPresentation =
                new RemoteViews(getPackageName(), R.layout.autofill_item);
        authPresentation.setTextViewText(R.id.entry_title,
                getString(R.string.unlock));
        authPresentation.setTextViewText(R.id.entry_subtitle,
                getString(R.string.vault_locked));
        dataset.setAuthentication(pendingIntent.getIntentSender());
      } else {
        // Pre-U devices: fill only after an in-app unlock session.
        return null;
      }
    }
    return dataset.build();
  }

  private static AutofillValue textValue(ViewNode node, String value) {
    if (node == null) {
      return AutofillValue.forText(value);
    }
    int type = node.getAutofillType();
    if (type == View.AUTOFILL_TYPE_TEXT || type == View.AUTOFILL_TYPE_NONE) {
      return AutofillValue.forText(value);
    }
    return null;
  }
}
