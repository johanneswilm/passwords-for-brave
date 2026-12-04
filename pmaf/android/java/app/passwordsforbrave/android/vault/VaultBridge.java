/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

package app.passwordsforbrave.android.vault;

import android.content.Context;

import java.io.File;

/**
 * JNI facade to the native vault. All mutations go through the native vault
 * sequence; the lock state below is app-side session policy (biometric gated,
 * auto-locks on timeout).
 */
public final class VaultBridge {
  static {
    System.loadLibrary("pmaf_native");
  }

  private static final long LOCK_TIMEOUT_MS = 5 * 60 * 1000;

  private static boolean sReady;
  private static final Object sLock = new Object();
  private static boolean sUnlocked;
  private static long sLastUnlockElapsedMs;

  private VaultBridge() {}

  public static void init(Context context) {
    synchronized (sLock) {
      if (sReady) {
        return;
      }
      File dir = context.getNoBackupFilesDir();
      File db = new File(dir, "Login Data");
      File seed = new File(dir, "chain.seed");
      sReady = nativeInit(db.getAbsolutePath(), seed.getAbsolutePath());
    }
  }

  public static boolean isReady() {
    synchronized (sLock) {
      return sReady;
    }
  }

  public static boolean hasUnlockSession() {
    synchronized (sLock) {
      if (!sUnlocked) {
        return false;
      }
      long elapsed = android.os.SystemClock.elapsedRealtime();
      if (elapsed - sLastUnlockElapsedMs > LOCK_TIMEOUT_MS) {
        sUnlocked = false;
        return false;
      }
      return true;
    }
  }

  public static void markUnlocked() {
    synchronized (sLock) {
      sUnlocked = true;
      sLastUnlockElapsedMs = android.os.SystemClock.elapsedRealtime();
    }
  }

  public static void lock() {
    synchronized (sLock) {
      sUnlocked = false;
    }
  }

  /**
   * Returns entries for the UI (passwords included only while an unlock
   * session is active). */
  public static VaultEntry[] list() {
    if (!sReady) {
      return new VaultEntry[0];
    }
    VaultEntry[] entries = nativeList(hasUnlockSession());
    return entries == null ? new VaultEntry[0] : entries;
  }

  public static VaultEntry[] search(String needle) {
    if (!sReady) {
      return new VaultEntry[0];
    }
    VaultEntry[] entries = nativeSearch(needle, hasUnlockSession());
    return entries == null ? new VaultEntry[0] : entries;
  }

  /** Credential matching for autofill. */
  public static VaultEntry[] queryByOrigin(String hostOrRealm,
                                           boolean includePasswords) {
    if (!sReady) {
      return new VaultEntry[0];
    }
    VaultEntry[] entries =
            nativeQueryByOrigin(hostOrRealm, includePasswords);
    return entries == null ? new VaultEntry[0] : entries;
  }

  public static boolean add(VaultEntry entry) {
    return sReady && nativeAdd(entry);
  }

  public static boolean update(VaultEntry entry) {
    return sReady && nativeUpdate(entry);
  }

  public static boolean remove(long primaryKey) {
    return sReady && nativeRemove(primaryKey);
  }

  public static void touch(long primaryKey) {
    if (sReady) {
      nativeTouch(primaryKey);
    }
  }

  public static boolean resetVault() {
    return sReady && nativeResetVault();
  }

  private static native boolean nativeInit(String dbPath, String seedPath);
  private static native boolean nativeAdd(VaultEntry entry);
  private static native boolean nativeUpdate(VaultEntry entry);
  private static native boolean nativeRemove(long primaryKey);
  private static native VaultEntry[] nativeList(boolean includePasswords);
  private static native VaultEntry[] nativeQueryByOrigin(String hostOrRealm,
                                                         boolean includePasswords);
  private static native VaultEntry[] nativeSearch(String needle,
                                                  boolean includePasswords);
  private static native void nativeTouch(long primaryKey);
  private static native boolean nativeResetVault();
}
