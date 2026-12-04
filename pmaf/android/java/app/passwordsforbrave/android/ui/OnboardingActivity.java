/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

package app.passwordsforbrave.android.ui;

import app.passwordsforbrave.android.util.InsetsSupport;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.view.WindowManager;

import app.passwordsforbrave.android.MainActivity;
import app.passwordsforbrave.android.R;

public class OnboardingActivity extends Activity {
  @Override
  protected void onCreate(Bundle savedInstanceState) {
    super.onCreate(savedInstanceState);
    getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE);
    setContentView(R.layout.onboarding_activity);
    InsetsSupport.apply(this);
    findViewById(R.id.btn_get_started).setOnClickListener(v -> {
      getSharedPreferences("pmaf", MODE_PRIVATE).edit()
              .putBoolean("intro_seen", true)
              .apply();
      startActivity(new Intent(this, MainActivity.class));
      finish();
    });
  }
}
