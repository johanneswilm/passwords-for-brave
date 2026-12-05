/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

package app.passwordsforbrave.android.vault;

import android.content.Context;
import android.net.Uri;

import org.chromium.base.Log;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * One-time migration helper: parses a Chrome/Bitwarden/KeePass-style CSV
 * (name,url,username,password[,note]) and inserts each usable row through
 * {@link VaultBridge#add}, so imported entries carry sync metadata exactly like
 * a native save and propagate over the chain.
 */
public final class VaultCsvImporter {
  public interface Callback {
    void onDone(int imported, int total);
  }

  private static final String TAG = "VaultCsvImporter";

  private VaultCsvImporter() {}

  public static void importCsv(Context context, Uri uri, Callback callback) {
    new Thread(() -> {
      int[] counts = runImport(context, uri);
      if (callback != null) {
        callback.onDone(counts[0], counts[1]);
      }
    }).start();
  }

  private static int[] runImport(Context context, Uri uri) {
    List<String[]> rows = new ArrayList<>();
    try (InputStream in = context.getContentResolver().openInputStream(uri);
         BufferedReader reader = new BufferedReader(
                 new InputStreamReader(in, StandardCharsets.UTF_8))) {
      String header = reader.readLine();
      if (header == null) {
        return new int[] {0, 0};
      }
      int[] cols = mapColumns(parseLine(header));
      String line;
      while ((line = reader.readLine()) != null) {
        if (line.isEmpty()) {
          continue;
        }
        rows.add(parseLine(line));
      }
      int imported = 0;
      Set<String> seen = existingKeys();
      for (String[] row : rows) {
        if (addRow(row, cols, seen)) {
          imported++;
        }
      }
      Log.i(TAG, "imported " + imported + " of " + rows.size());
      return new int[] {imported, rows.size()};
    } catch (Exception e) {
      return new int[] {0, rows.size()};
    }
  }

  private static Set<String> existingKeys() {
    Set<String> keys = new HashSet<>();
    for (VaultEntry entry : VaultBridge.list()) {
      keys.add(key(entry.signonRealm, entry.username));
    }
    return keys;
  }

  private static String key(String realm, String username) {
    return (realm == null ? "" : realm) + "\u0000"
            + (username == null ? "" : username);
  }

  private static int[] mapColumns(String[] header) {
    int name = -1;
    int url = -1;
    int user = -1;
    int pass = -1;
    int note = -1;
    for (int i = 0; i < header.length; i++) {
      String h = header[i].trim().toLowerCase();
      if (h.equals("name")) {
        name = i;
      } else if (h.equals("url") || h.equals("login_uri")) {
        url = i;
      } else if (h.equals("username") || h.equals("login_username")) {
        user = i;
      } else if (h.equals("password") || h.equals("login_password")) {
        pass = i;
      } else if (h.equals("note") || h.equals("notes")) {
        note = i;
      }
    }
    return new int[] {name, url, user, pass, note};
  }

  private static boolean addRow(String[] row, int[] cols, Set<String> seen) {
    String url = field(row, cols[1]);
    String username = field(row, cols[2]);
    String password = field(row, cols[3]);
    String note = field(row, cols[4]);
    if (password == null || password.isEmpty()) {
      return false;
    }
    String signonRealm = realmFor(url);
    if (signonRealm == null) {
      return false;
    }
    String k = key(signonRealm, username);
    if (seen.contains(k)) {
      return false;
    }
    VaultEntry entry = new VaultEntry();
    entry.signonRealm = signonRealm;
    entry.url = isHttp(url) ? url
                            : "android://" + signonRealm.substring(
                                      "android://".length()) + "/";
    entry.action = entry.url;
    entry.username = username == null ? "" : username;
    entry.password = password;
    entry.note = note == null ? "" : note;
    long now = System.currentTimeMillis();
    entry.createdMs = now;
    entry.modifiedMs = now;
    if (!VaultBridge.add(entry)) {
      return false;
    }
    seen.add(k);
    return true;
  }

  private static boolean isHttp(String url) {
    return url != null
            && (url.startsWith("http://") || url.startsWith("https://"));
  }

  /** Web URL -> https://<host>; Android package name -> android://<pkg>. */
  private static String realmFor(String url) {
    if (url == null || url.isEmpty()) {
      return null;
    }
    if (isHttp(url)) {
      try {
        String host = new java.net.URI(url).getHost();
        return host == null ? null : "https://" + host;
      } catch (java.net.URISyntaxException e) {
        return null;
      }
    }
    String pkg = url;
    if (pkg.startsWith("androidapp://")) {
      pkg = pkg.substring("androidapp://".length());
    } else if (pkg.startsWith("android://")) {
      pkg = pkg.substring("android://".length());
    }
    if (pkg.matches("[A-Za-z][A-Za-z0-9_]*(\\.[A-Za-z0-9_]+)+")) {
      return "android://" + pkg;
    }
    return null;
  }

  private static String field(String[] row, int idx) {
    return idx >= 0 && idx < row.length ? row[idx] : null;
  }

  /** RFC 4180-ish splitter honoring double-quoted fields and "" escapes. */
  static String[] parseLine(String line) {
    List<String> out = new ArrayList<>();
    StringBuilder cur = new StringBuilder();
    boolean quoted = false;
    for (int i = 0; i < line.length(); i++) {
      char c = line.charAt(i);
      if (quoted) {
        if (c == '"') {
          if (i + 1 < line.length() && line.charAt(i + 1) == '"') {
            cur.append('"');
            i++;
          } else {
            quoted = false;
          }
        } else {
          cur.append(c);
        }
      } else if (c == '"') {
        quoted = true;
      } else if (c == ',') {
        out.add(cur.toString());
        cur.setLength(0);
      } else {
        cur.append(c);
      }
    }
    out.add(cur.toString());
    return out.toArray(new String[0]);
  }
}
