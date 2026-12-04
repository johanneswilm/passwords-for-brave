/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

package app.passwordsforbrave.android.sync;

/**
 * Seed custody surface of the JNI facade. The seed is stored wrapped by the
 * Android Keystore and is only ever decrypted transiently to join the chain
 * (Phase 2 sync engine).
 */
public final class SyncBridge {
  private SyncBridge() {}

  public static boolean saveSeed(String seedWords) {
    return nativeSaveSeed(normalize(seedWords));
  }

  public static boolean hasSeed() {
    return nativeHasSeed();
  }

  public static String loadSeed() {
    return nativeLoadSeed();
  }

  public static boolean clearSeed() {
    return nativeClearSeed();
  }

  public static int wordCount(String seedWords) {
    return normalize(seedWords).split("\\s+").length;
  }

  /**
   * Joins the chain with the given seed words (must be saved first). Blocks;
   * call off the UI thread.
   */
  public static boolean joinChain(String seedWords) {
    return nativeJoinChain(normalize(seedWords));
  }

  /** Leaves the chain and drops local copies of synced data. */
  public static boolean leaveChain() {
    return nativeLeaveChain();
  }

  /** True once the sync engine has completed its startup. */
  public static boolean isSyncJoined() {
    return nativeSyncJoined();
  }

  /** JSON engine status (joined / last cycle / device GUID); "{}" if idle. */
  public static String statusJson() {
    String json = nativeSyncStatus();
    return json == null ? "{}" : json;
  }

  private static String normalize(String raw) {
    if (raw == null) {
      return "";
    }
    return raw.trim().replaceAll("\\s+", " ").toLowerCase(java.util.Locale.ROOT);
  }

  private static native boolean nativeSaveSeed(String seedWords);
  private static native boolean nativeHasSeed();
  private static native String nativeLoadSeed();
  private static native boolean nativeClearSeed();
  private static native boolean nativeJoinChain(String seedWords);
  private static native boolean nativeLeaveChain();
  private static native boolean nativeSyncJoined();
  private static native String nativeSyncStatus();
}
