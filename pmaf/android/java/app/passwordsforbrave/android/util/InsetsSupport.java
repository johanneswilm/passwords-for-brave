/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

package app.passwordsforbrave.android.util;

import android.app.Activity;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowInsets;

/**
 * Applies system-bar insets as padding to the root content view so content
 * (e.g. the add button at the bottom) is not covered by the navigation bar on
 * Android 15+ where edge-to-edge is enforced.
 */
public final class InsetsSupport {
  private InsetsSupport() {}

  public static void apply(Activity activity) {
    View contentView = activity.findViewById(android.R.id.content);
    View target = activity.getWindow().getDecorView();
    if (contentView instanceof ViewGroup
            && ((ViewGroup) contentView).getChildCount() > 0) {
      target = ((ViewGroup) contentView).getChildAt(0);
    }
    final View padTarget = target;
    final int baseLeft = padTarget.getPaddingLeft();
    final int baseTop = padTarget.getPaddingTop();
    final int baseRight = padTarget.getPaddingRight();
    final int baseBottom = padTarget.getPaddingBottom();
    padTarget.setOnApplyWindowInsetsListener((v, insets) -> {
      int left;
      int top;
      int right;
      int bottom;
      if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.R) {
        android.graphics.Insets bars = insets.getInsets(
                WindowInsets.Type.systemBars()
                        | WindowInsets.Type.displayCutout());
        left = bars.left;
        top = bars.top;
        right = bars.right;
        bottom = bars.bottom;
      } else {
        left = insets.getSystemWindowInsetLeft();
        top = insets.getSystemWindowInsetTop();
        right = insets.getSystemWindowInsetRight();
        bottom = insets.getSystemWindowInsetBottom();
      }
      v.setPadding(baseLeft + left, baseTop + top, baseRight + right,
              baseBottom + bottom);
      return insets;
    });
    padTarget.requestApplyInsets();
  }
}
