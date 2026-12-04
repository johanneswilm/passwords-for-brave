/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

// jni_zero "CalledByNative multiplexing" tables are normally emitted by the
// generate_final_jni step for a full Chromium Java app. This APK ships no
// Chromium Java classes, so those tables are referenced (by compiled-in glue
// in components/sync and friends) but never defined. They are never
// dereferenced at runtime in this app: the Java-facing bridge objects
// (SyncServiceAndroidBridge, Java PrefService, ...) are only created when a
// Java object exists, which never happens here. Define minimal well-typed
// tables so the standalone .so links.

#include <atomic>
#include <cstdint>

#include <jni.h>

#include "third_party/jni_zero/jni_zero_internal.h"

namespace jni_zero::internal {

// Definitions for the extern tables declared in jni_zero_internal.h.
const char kClassNameStringPool[] = "";
const char kMethodNameStringPool[] = "";
const char kDescriptorStringPool[] = "";
const uint16_t kClassNameOffsets[] = {0};
const CalledByNativeDescriptor kCbnDescriptors[] = {{0, 0, 0}};
std::atomic<jclass> cached_jclasses[] = {nullptr};
std::atomic<jmethodID> cached_method_ids[] = {nullptr};

extern const uint16_t
    kCbnIdx_org_chromium_components_prefs_PrefService_clearNativePtr = 0;
extern const uint16_t
    kCbnIdx_org_chromium_components_signin_base_CoreAccountInfo_Constructor__CoreAccountId__String__GaiaId =
        0;
extern const uint16_t
    kCbnIdx_org_chromium_components_sync_ExplicitPassphrasePlatformClient_setExplicitDecryptionPassphrase__CoreAccountInfo__byteArray =
        0;
extern const uint16_t
    kCbnIdx_org_chromium_components_sync_SyncServiceImpl_Constructor__long = 0;
extern const uint16_t kCbnIdx_org_chromium_components_sync_SyncServiceImpl_destroy = 0;
extern const uint16_t
    kCbnIdx_org_chromium_components_sync_SyncServiceImpl_syncStateChanged = 0;
extern const uint16_t
    kCbnIdx_org_chromium_google_1apis_gaia_CoreAccountId_Constructor__GaiaId =
        0;
extern const uint16_t kCbnIdx_org_chromium_google_1apis_gaia_GaiaId_Constructor__String =
    0;
extern const uint16_t kCbnIdx_org_chromium_ui_base_DeviceFormFactor_isTablet = 0;

}  // namespace jni_zero::internal
