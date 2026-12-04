/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

#include "brave/pmaf/core/crypto/keystore.h"

#include <string>
#include <utility>
#include <vector>



namespace pmaf {
namespace {

constexpr char kBridgePath[] =
    "app/passwordsforbrave/android/crypto/KeystoreBridge";

// Cached once from a thread whose classloader can see the app class
// (InitKeystoreBridge is called from a Java-native entry point); native
// threads cannot FindClass app classes otherwise.
// Raw JVM handle; avoids base::android/jni_zero, which needs generated hash
// tables absent from this standalone app.
JavaVM* g_jvm = nullptr;
constinit jobject g_bridge_class = nullptr;  // global ref

// Calls a static ([B)[B bridge method. Uses only raw JNI: this .so links
// without jni_zero (none of its generated hash tables exist in the app).
base::expected<std::vector<uint8_t>, std::string> CallBridge(
    const char* method_name, base::span<const uint8_t> input) {
  if (!g_jvm) {
    return base::unexpected("no JVM");
  }
  JNIEnv* env = nullptr;
  if (g_jvm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) !=
      JNI_OK) {
    if (g_jvm->AttachCurrentThread(&env, nullptr) != JNI_OK) {
      return base::unexpected("no JNI env");
    }
  }
  if (!g_bridge_class) {
    return base::unexpected("KeystoreBridge class not initialized");
  }
  auto clazz = static_cast<jclass>(g_bridge_class);
  jmethodID method =
      env->GetStaticMethodID(clazz, method_name, "([B)[B");
  if (!method) {
    env->ExceptionClear();
    return base::unexpected("KeystoreBridge method not found");
  }
  auto input_array = env->NewByteArray(static_cast<jsize>(input.size()));
  if (!input_array) {
    env->ExceptionClear();
    return base::unexpected("allocation failed");
  }
  if (!input.empty()) {
    env->SetByteArrayRegion(input_array, 0, static_cast<jsize>(input.size()),
                            reinterpret_cast<const jbyte*>(input.data()));
  }
  auto result = static_cast<jbyteArray>(env->CallStaticObjectMethod(
      clazz, method, input_array));
  env->DeleteLocalRef(input_array);
  if (env->ExceptionCheck()) {
    env->ExceptionDescribe();
    env->ExceptionClear();
    return base::unexpected("keystore operation threw");
  }
  if (!result) {
    return base::unexpected("keystore operation returned null");
  }
  const jsize len = env->GetArrayLength(result);
  std::vector<uint8_t> out(static_cast<size_t>(len));
  if (len) {
    env->GetByteArrayRegion(result, 0, len,
                            reinterpret_cast<jbyte*>(out.data()));
  }
  env->DeleteLocalRef(result);
  return out;
}

}  // namespace

bool InitKeystoreBridge(JavaVM* vm, JNIEnv* env) {
  g_jvm = vm;
  if (g_bridge_class) {
    return true;
  }
  jobject local = env->FindClass(kBridgePath);
  if (!local) {
    env->ExceptionClear();
    return false;
  }
  g_bridge_class = env->NewGlobalRef(local);
  env->DeleteLocalRef(local);
  return g_bridge_class != nullptr;
}

base::expected<std::vector<uint8_t>, std::string> EncryptWithKeystore(
    base::span<const uint8_t> plaintext) {
  return CallBridge("encryptBytes", plaintext);
}

base::expected<std::vector<uint8_t>, std::string> DecryptWithKeystore(
    base::span<const uint8_t> ciphertext) {
  return CallBridge("decryptBytes", ciphertext);
}

}  // namespace pmaf
