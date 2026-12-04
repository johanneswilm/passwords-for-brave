/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

#ifndef PMAF_CORE_CRYPTO_KEYSTORE_KEY_PROVIDER_H_
#define PMAF_CORE_CRYPTO_KEYSTORE_KEY_PROVIDER_H_

#include <string>
#include <vector>

#include "base/files/file_path.h"
#include "components/os_crypt/async/browser/key_provider.h"

namespace pmaf {

// KeyProvider for os_crypt_async on Android: a random 256-bit AES key whose
// at-rest copy is wrapped by the app's Android Keystore key (see
// KeystoreBridge). This gives LoginDatabase real encryption instead of the
// Android-platform no-op that stock Chromium OS crypt has.
class KeystoreKeyProvider : public os_crypt_async::KeyProvider {
 public:
  // |key_path| holds the Keystore-wrapped key bytes.
  explicit KeystoreKeyProvider(const base::FilePath& key_path);
  ~KeystoreKeyProvider() override;

  KeystoreKeyProvider(const KeystoreKeyProvider&) = delete;
  KeystoreKeyProvider& operator=(const KeystoreKeyProvider&) = delete;

  // os_crypt_async::KeyProvider:
  void GetKey(KeyCallback callback) override;
  bool UseForEncryption() override;

 private:
  std::vector<uint8_t> LoadOrCreateWrappedKey();

  base::FilePath key_path_;
  std::vector<uint8_t> wrapped_key_;
  bool key_ready_ = false;
};

}  // namespace pmaf

#endif  // PMAF_CORE_CRYPTO_KEYSTORE_KEY_PROVIDER_H_
