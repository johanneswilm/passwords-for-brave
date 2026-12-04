/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

#include "brave/pmaf/core/crypto/keystore_key_provider.h"

#include <string>
#include <utility>

#include "base/files/file_util.h"
#include "base/rand_util.h"
#include "brave/pmaf/core/crypto/keystore.h"
#include "components/os_crypt/async/common/algorithm.mojom.h"
#include "components/os_crypt/async/common/encryptor.h"

namespace pmaf {
namespace {

constexpr char kKeyTag[] = "pmaf_keystore_v1";
constexpr size_t kKeySize = os_crypt_async::Encryptor::Key::kAES256GCMKeySize;

}  // namespace

KeystoreKeyProvider::KeystoreKeyProvider(const base::FilePath& key_path)
    : key_path_(key_path) {}

KeystoreKeyProvider::~KeystoreKeyProvider() = default;

std::vector<uint8_t> KeystoreKeyProvider::LoadOrCreateWrappedKey() {
  std::string wrapped_text;
  if (base::ReadFileToString(key_path_, &wrapped_text)) {
    return std::vector<uint8_t>(wrapped_text.begin(), wrapped_text.end());
  }
  std::vector<uint8_t> key(kKeySize);
  base::RandBytes(key);
  auto wrapped = EncryptWithKeystore(key);
  if (!wrapped.has_value()) {
    return {};
  }
  const std::string_view data(reinterpret_cast<const char*>(wrapped->data()),
                              wrapped->size());
  if (!base::WriteFile(key_path_, data)) {
    return {};
  }
  return *wrapped;
}

void KeystoreKeyProvider::GetKey(KeyCallback callback) {
  if (!key_ready_) {
    wrapped_key_ = LoadOrCreateWrappedKey();
    key_ready_ = true;
  }
  if (wrapped_key_.empty()) {
    std::move(callback).Run(
        kKeyTag, base::unexpected(KeyError::kPermanentlyUnavailable));
    return;
  }
  auto key = DecryptWithKeystore(wrapped_key_);
  if (!key.has_value() || key->size() != kKeySize) {
    std::move(callback).Run(
        kKeyTag, base::unexpected(KeyError::kTemporarilyUnavailable));
    return;
  }
  std::move(callback).Run(
      kKeyTag, os_crypt_async::Encryptor::Key(
                   *key, os_crypt_async::mojom::Algorithm::kAES256GCM));
}

bool KeystoreKeyProvider::UseForEncryption() {
  return true;
}

}  // namespace pmaf
