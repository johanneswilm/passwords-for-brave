/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

package app.passwordsforbrave.android;

import android.app.Application;

import app.passwordsforbrave.android.vault.VaultBridge;

public class PmafApplication extends Application {
  @Override
  public void onCreate() {
    super.onCreate();
    VaultBridge.init(this);
  }
}
