/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

package app.passwordsforbrave.android.autofill;

import android.app.assist.AssistStructure;
import android.app.assist.AssistStructure.ViewNode;
import android.view.View;
import android.view.autofill.AutofillId;
import android.view.inputmethod.EditorInfo;

import android.util.ArrayMap;
import android.view.View;
import android.view.autofill.AutofillId;
import android.view.inputmethod.EditorInfo;

import java.util.Locale;
import java.util.Map;

/**
 * Classifies credential fields in an {@link AssistStructure}.
 *
 * <p>Adapted from BraveAutofillViewStructureParser (brave-core PR #35567,
 * MPL-2.0): same three-layer detection (explicit autofill hints → keyword
 * heuristics → Chromium WebView HTML metadata), narrowed to credential
 * fields (username / email / password) and extended for username and
 * password input types. See
 * brave/browser/autofill/android/java/src/org/chromium/chrome/browser/autofill/
 * for the upstream address-oriented original.
 */
public final class PmafViewStructureParser {
  private static final String HTML_ATTR_COMPUTED_AUTOFILL_HINTS =
          "computed-autofill-hints";
  private static final String HTML_ATTR_NAME = "name";
  private static final String HTML_ATTR_LABEL = "label";
  private static final String HTML_ATTR_VISIBILITY = "visibility";
  private static final String HTML_VALUE_INVISIBLE = "invisible";
  private static final int MIN_VISIBLE_SIZE_PX = 10;
  private static final String EDIT_TEXT_CLASS = "EditText";

  // W3C autocomplete tokens relevant to credentials.
  static final String W3C_USERNAME = "username";
  static final String W3C_NEW_PASSWORD = "new-password";
  static final String W3C_CURRENT_PASSWORD = "current-password";
  static final String W3C_EMAIL = "email";
  static final String W3C_ONE_TIME_CODE = "one-time-code";

  // Chromium computed-autofill-hints values (FieldTypeToStringView).
  static final String COMPUTED_USERNAME = "USERNAME";
  static final String COMPUTED_PASSWORD = "PASSWORD";
  static final String COMPUTED_CONFIRMATION_PASSWORD = "CONFIRMATION_PASSWORD";
  static final String COMPUTED_EMAIL_ADDRESS = "EMAIL_ADDRESS";

  static final String KEYWORD_PASSWORD = "password";
  static final String KEYWORD_PASSWD = "passwd";
  static final String KEYWORD_PIN = "pin";
  static final String KEYWORD_USERNAME = "username";
  static final String KEYWORD_LOGIN = "login";
  static final String KEYWORD_USER = "user";
  static final String KEYWORD_ACCOUNT = "account";
  static final String KEYWORD_EMAIL = "email";
  static final String KEYWORD_LABEL = "label";
  static final String KEYWORD_CONTAINER = "container";

  private PmafViewStructureParser() {}

  public static Map<String, AutofillId> findCredentialFields(
          AssistStructure structure, Map<AutofillId, ViewNode> nodesMap) {
    Map<String, AutofillId> fields = new ArrayMap<>();
    int windows = structure.getWindowNodeCount();
    for (int i = 0; i < windows; i++) {
      AssistStructure.WindowNode windowNode = structure.getWindowNodeAt(i);
      addFields(fields, windowNode.getRootViewNode(), nodesMap, 0, 0,
              windowNode.getWidth(), windowNode.getHeight());
    }
    return fields;
  }

  public static ViewNode findFocusedNode(AssistStructure structure) {
    int windows = structure.getWindowNodeCount();
    for (int i = 0; i < windows; i++) {
      ViewNode focused = findFocusedNode(structure.getWindowNodeAt(i).getRootViewNode());
      if (focused != null) {
        return focused;
      }
    }
    return null;
  }

  private static ViewNode findFocusedNode(ViewNode node) {
    int children = node.getChildCount();
    for (int i = 0; i < children; i++) {
      ViewNode focused = findFocusedNode(node.getChildAt(i));
      if (focused != null) {
        return focused;
      }
    }
    return node.isFocused() ? node : null;
  }

  public static boolean isLoginForm(Map<String, AutofillId> fields) {
    return fields.containsKey(View.AUTOFILL_HINT_PASSWORD)
            || fields.containsKey(View.AUTOFILL_HINT_USERNAME);
  }

  /**
   * Keeps only fields sharing the focused node's web origin. For web forms
   * Chromium stamps every node with its real origin; for native apps
   * webDomain is null everywhere and the structure is left as-is. Mirrors
   * BraveAutofillServiceImpl.restrictToFocusedOrigin.
   */
  public static Map<String, AutofillId> restrictToFocusedOrigin(
          Map<String, AutofillId> fields, Map<AutofillId, ViewNode> nodesMap,
          ViewNode focusedNode) {
    if (focusedNode == null) {
      return fields;
    }
    String trustedDomain = focusedNode.getWebDomain();
    if (trustedDomain == null) {
      return fields;
    }
    Map<String, AutofillId> restricted = new ArrayMap<>();
    for (Map.Entry<String, AutofillId> entry : fields.entrySet()) {
      ViewNode node = nodesMap.get(entry.getValue());
      if (node != null && trustedDomain.equals(node.getWebDomain())) {
        restricted.put(entry.getKey(), entry.getValue());
      }
    }
    return restricted;
  }

  private static void addFields(Map<String, AutofillId> fields, ViewNode node,
                                Map<AutofillId, ViewNode> nodesMap, int left,
                                int top, int windowWidth, int windowHeight) {
    int nodeLeft = left + node.getLeft();
    int nodeTop = top + node.getTop();
    if (isNodeVisible(node, nodeLeft, nodeTop, windowWidth, windowHeight)) {
      String hint = getHint(node, fields);
      if (hint != null) {
        AutofillId id = node.getAutofillId();
        if (id != null && !fields.containsKey(hint)) {
          fields.put(hint, id);
          nodesMap.put(id, node);
        }
      }
    }
    int children = node.getChildCount();
    for (int i = 0; i < children; i++) {
      addFields(fields, node.getChildAt(i), nodesMap, nodeLeft, nodeTop,
              windowWidth, windowHeight);
    }
  }

  static boolean isNodeVisible(ViewNode node, int left, int top,
                               int windowWidth, int windowHeight) {
    if (node.getVisibility() != View.VISIBLE) {
      return false;
    }
    int width = node.getWidth();
    int height = node.getHeight();
    if (width < MIN_VISIBLE_SIZE_PX || height < MIN_VISIBLE_SIZE_PX) {
      return false;
    }
    if (windowWidth > 0 && windowHeight > 0) {
      if (left + width <= 0 || top + height <= 0) {
        return false;
      }
      if (left >= windowWidth || top >= windowHeight) {
        return false;
      }
    }
    return !isMarkedInvisibleByHtml(node);
  }

  static boolean isMarkedInvisibleByHtml(ViewNode node) {
    if (node.getHtmlInfo() == null || node.getHtmlInfo().getAttributes() == null) {
      return false;
    }
    for (android.util.Pair<String, String> attr : node.getHtmlInfo().getAttributes()) {
      if (HTML_ATTR_VISIBILITY.equals(attr.first)) {
        return HTML_VALUE_INVISIBLE.equals(attr.second);
      }
    }
    return false;
  }

  private static String getHint(ViewNode node, Map<String, AutofillId> existingFields) {
    // Layer 1: explicit autofill hints.
    String[] hints = node.getAutofillHints();
    if (hints != null && hints.length > 0 && hints[0] != null && !hints[0].isEmpty()) {
      String mapped = mapAutofillHint(hints[0]);
      if (mapped != null && !existingFields.containsKey(mapped)) {
        return mapped;
      }
    }

    // Input type first for password fields: password inputs are the most
    // reliable signal anywhere.
    if (isPasswordField(node.getInputType())) {
      if (!existingFields.containsKey(View.AUTOFILL_HINT_PASSWORD)) {
        return View.AUTOFILL_HINT_PASSWORD;
      }
    }

    // Layer 2: keyword heuristics on hint text, resource id, EditText content.
    String hint = inferHint(node.getHint());
    if (hint != null && !existingFields.containsKey(hint)) {
      return hint;
    }
    hint = inferHint(node.getIdEntry());
    if (hint != null && !existingFields.containsKey(hint)) {
      return hint;
    }
    CharSequence text = node.getText();
    CharSequence className = node.getClassName();
    if (text != null && className != null && className.toString().contains(EDIT_TEXT_CLASS)) {
      hint = inferHint(text.toString());
      if (hint != null && !existingFields.containsKey(hint)) {
        return hint;
      }
    }

    // Layer 3: WebView HTML metadata.
    return getHintFromHtmlInfo(node, existingFields);
  }

  private static String getHintFromHtmlInfo(ViewNode node,
                                            Map<String, AutofillId> existingFields) {
    if (node.getHtmlInfo() == null || node.getHtmlInfo().getAttributes() == null) {
      return null;
    }
    String computedHints = null;
    String nameAttr = null;
    String labelAttr = null;
    for (android.util.Pair<String, String> attr : node.getHtmlInfo().getAttributes()) {
      if (HTML_ATTR_COMPUTED_AUTOFILL_HINTS.equals(attr.first)) {
        computedHints = attr.second;
      } else if (HTML_ATTR_NAME.equals(attr.first)) {
        nameAttr = attr.second;
      } else if (HTML_ATTR_LABEL.equals(attr.first)) {
        labelAttr = attr.second;
      }
    }
    String hint = mapComputedAutofillHint(computedHints);
    if (hint != null && !existingFields.containsKey(hint)) {
      return hint;
    }
    hint = inferHint(nameAttr);
    if (hint != null && !existingFields.containsKey(hint)) {
      return hint;
    }
    hint = inferHint(labelAttr);
    return hint != null && !existingFields.containsKey(hint) ? hint : null;
  }

  static String mapComputedAutofillHint(String hint) {
    if (hint == null) {
      return null;
    }
    switch (hint) {
      case COMPUTED_USERNAME:
        return View.AUTOFILL_HINT_USERNAME;
      case COMPUTED_PASSWORD:
      case COMPUTED_CONFIRMATION_PASSWORD:
        return View.AUTOFILL_HINT_PASSWORD;
      case COMPUTED_EMAIL_ADDRESS:
        return View.AUTOFILL_HINT_EMAIL_ADDRESS;
      default:
        return null;
    }
  }

  static boolean isPasswordField(int inputType) {
    int variation = inputType & EditorInfo.TYPE_MASK_VARIATION;
    return variation == EditorInfo.TYPE_TEXT_VARIATION_PASSWORD
            || variation == EditorInfo.TYPE_TEXT_VARIATION_WEB_PASSWORD
            || variation == EditorInfo.TYPE_NUMBER_VARIATION_PASSWORD;
  }

  static String inferHint(String raw) {
    if (raw == null || raw.isEmpty()) {
      return null;
    }
    String hint = raw.toLowerCase(Locale.getDefault());
    if (hint.contains(KEYWORD_LABEL) || hint.contains(KEYWORD_CONTAINER)) {
      return null;
    }
    if (hint.contains(KEYWORD_PASSWORD) || hint.contains(KEYWORD_PASSWD)) {
      return View.AUTOFILL_HINT_PASSWORD;
    }
    if (hint.contains(KEYWORD_USERNAME)
            || (hint.contains(KEYWORD_LOGIN) && hint.contains("id"))
            || hint.contains(KEYWORD_USER) || hint.contains(KEYWORD_ACCOUNT)) {
      return View.AUTOFILL_HINT_USERNAME;
    }
    if (hint.contains(KEYWORD_EMAIL)) {
      return View.AUTOFILL_HINT_EMAIL_ADDRESS;
    }
    return null;
  }

  static String mapAutofillHint(String hint) {
    switch (hint) {
      case View.AUTOFILL_HINT_USERNAME:
      case View.AUTOFILL_HINT_PASSWORD:
      case View.AUTOFILL_HINT_EMAIL_ADDRESS:
        return hint;
      case W3C_CURRENT_PASSWORD:
      case W3C_NEW_PASSWORD:
        return View.AUTOFILL_HINT_PASSWORD;
      case W3C_EMAIL:
        return View.AUTOFILL_HINT_EMAIL_ADDRESS;
      default:
        return null;
    }
  }
}
