/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

package app.passwordsforbrave.android.autofill;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.SigningInfo;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.MessageDigest;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * On-device replacement for Google's affiliation service: verifies that a
 * native app requesting a fill for <domain> is authorized by that domain via
 * Digital Asset Links (https://domain/.well-known/assetlinks.json with a
 * delegate_credential statement naming the package + signing fingerprint).
 * Results cached in-process; only assetlinks URLs are fetched.
 */
public final class AssetLinksVerifier {
  private static final long CACHE_TTL_MS = 7 * 24 * 60 * 60 * 1000L;
  private static final int TIMEOUT_MS = 5000;
  private static final Map<String, CacheEntry> sCache = new ConcurrentHashMap<>();

  private static final class CacheEntry {
    final boolean allowed;
    final long expiryMs;

    CacheEntry(boolean allowed, long expiryMs) {
      this.allowed = allowed;
      this.expiryMs = expiryMs;
    }
  }

  private AssetLinksVerifier() {}

  public static boolean isAppAuthorizedForDomain(Context context,
                                                  String packageName,
                                                  String domain) {
    if (packageName == null || domain == null || domain.isEmpty()) {
      return false;
    }
    String key = packageName + "|" + domain.toLowerCase(java.util.Locale.ROOT);
    CacheEntry cached = sCache.get(key);
    long now = System.currentTimeMillis();
    if (cached != null && cached.expiryMs > now) {
      return cached.allowed;
    }
    boolean allowed = verify(context, packageName, domain);
    sCache.put(key, new CacheEntry(allowed, now + CACHE_TTL_MS));
    return allowed;
  }

  private static boolean verify(Context context, String packageName,
                                String domain) {
    try {
      String json = fetchAssetLinks(domain);
      if (json == null) {
        return false;
      }
      Map<String, String> fingerprints = getAppFingerprints(context, packageName);
      if (fingerprints.isEmpty()) {
        return false;
      }
      JSONArray statements = new JSONArray(json);
      for (int i = 0; i < statements.length(); i++) {
        JSONObject statement = statements.getJSONObject(i);
        JSONArray relations = statement.optJSONArray("relation");
        if (relations == null
                || !containsDelegateCredential(relations)) {
          continue;
        }
        JSONObject target = statement.optJSONObject("target");
        if (target == null
                || !"android".equals(target.optString("namespace"))
                || !packageName.equalsIgnoreCase(
                        target.optString("package_name"))) {
          continue;
        }
        String fingerprint = target.optString("fingerprint", "");
        if (fingerprints.containsKey(fingerprint.toUpperCase(java.util.Locale.ROOT))) {
          return true;
        }
      }
      return false;
    } catch (Exception e) {
      return false;
    }
  }

  private static boolean containsDelegateCredential(JSONArray relations) {
    for (int i = 0; i < relations.length(); i++) {
      if ("delegate_credential".equals(relations.optString(i))) {
        return true;
      }
    }
    return false;
  }

  // ChromiumNetworkAdapter is a chrome-internal helper; this app is a
  // standalone package and uses the platform HTTPS stack directly.
  @SuppressWarnings("UseNetworkAnnotations")
  private static String fetchAssetLinks(String domain) throws Exception {
    URL url = new URL("https://" + domain + "/.well-known/assetlinks.json");
    HttpURLConnection connection = (HttpURLConnection) url.openConnection();
    // HttpsURLConnection is the only accepted type: refuse plain http.
    if (!(connection instanceof javax.net.ssl.HttpsURLConnection)) {
      return null;
    }
    connection.setConnectTimeout(TIMEOUT_MS);
    connection.setReadTimeout(TIMEOUT_MS);
    connection.setInstanceFollowRedirects(false);
    try {
      if (connection.getResponseCode() != HttpURLConnection.HTTP_OK) {
        return null;
      }
      InputStream in = connection.getInputStream();
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      byte[] buffer = new byte[8192];
      int read;
      int total = 0;
      while ((read = in.read(buffer)) > 0) {
        total += read;
        if (total > 256 * 1024) {
          return null; // pathological payload
        }
        out.write(buffer, 0, read);
      }
      return out.toString("UTF-8");
    } finally {
      connection.disconnect();
    }
  }

  private static Map<String, String> getAppFingerprints(Context context,
                                                        String packageName)
          throws PackageManager.NameNotFoundException {
    Map<String, String> result = new HashMap<>();
    PackageInfo info = context.getPackageManager()
            .getPackageInfo(packageName,
                    PackageManager.GET_SIGNING_CERTIFICATES);
    SigningInfo signingInfo = info.signingInfo;
    if (signingInfo == null) {
      return result;
    }
    for (android.content.pm.Signature signature
            : signingInfo.getApkContentsSigners()) {
      String hex = sha256Hex(signature.toByteArray());
      if (hex != null) {
        result.put(hex, hex);
      }
    }
    return result;
  }

  private static String sha256Hex(byte[] bytes) {
    try {
      MessageDigest digest = MessageDigest.getInstance("SHA-256");
      byte[] hash = digest.digest(bytes);
      StringBuilder sb = new StringBuilder(hash.length * 2);
      for (byte b : hash) {
        sb.append(String.format("%02X", b));
      }
      return sb.toString();
    } catch (Exception e) {
      return null;
    }
  }
}
