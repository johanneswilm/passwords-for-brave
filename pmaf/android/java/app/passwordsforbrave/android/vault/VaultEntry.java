/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

package app.passwordsforbrave.android.vault;

/** POJO mirrored field-by-field by the native JNI facade (pmaf/jni). */
public class VaultEntry {
  public long primaryKey = -1;
  public String signonRealm;
  public String url;
  public String action;
  public String username;
  public String password;
  public String note;
  public long createdMs;
  public long modifiedMs;
  public long lastUsedMs;

  public String displayOrigin() {
    String source = !signonRealm.isEmpty() ? signonRealm : url;
    try {
      java.net.URI uri = new java.net.URI(source);
      if (uri.getHost() != null) {
        return uri.getHost();
      }
    } catch (java.net.URISyntaxException e) {
      // Fall through to raw display below.
    }
    return source;
  }
}
