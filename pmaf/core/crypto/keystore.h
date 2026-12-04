/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

#ifndef PMAF_CORE_CRYPTO_KEYSTORE_H_
#define PMAF_CORE_CRYPTO_KEYSTORE_H_

#include <jni.h>

#include <stdint.h>

#include <string>
#include <vector>

#include "base/containers/span.h"
#include "base/types/expected.h"

namespace pmaf {

// Caches the KeystoreBridge class from a thread that can see app classes;
// call from a Java-native entry point before any crypto call.
bool InitKeystoreBridge(JavaVM* vm, JNIEnv* env);

// AES-GCM encryption with a non-exportable Android Keystore key. The Java
// counterpart (app.passwordsforbrave.android.crypto.KeystoreBridge) owns the
// key; the ciphertext framing (IV || tag || body) is defined there.
base::expected<std::vector<uint8_t>, std::string> EncryptWithKeystore(
    base::span<const uint8_t> plaintext);

base::expected<std::vector<uint8_t>, std::string> DecryptWithKeystore(
    base::span<const uint8_t> ciphertext);

}  // namespace pmaf

#endif  // PMAF_CORE_CRYPTO_KEYSTORE_H_
