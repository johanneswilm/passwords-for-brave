/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

#ifndef PMAF_CORE_CRYPTO_SEED_STORE_H_
#define PMAF_CORE_CRYPTO_SEED_STORE_H_

#include <string>

#include "base/files/file_path.h"
#include "base/types/expected.h"

namespace pmaf {

// The sync-chain seed (25 words) is the custody root for the user's whole
// chain: stored wrapped by the Android Keystore key, never logged, never sent
// anywhere.
class SeedStore {
 public:
  explicit SeedStore(const base::FilePath& path);
  ~SeedStore();

  base::expected<void, std::string> Save(const std::string& seed_words);
  base::expected<std::string, std::string> Load();
  bool HasSeed();
  base::expected<void, std::string> Clear();

 private:
  base::FilePath path_;
};

}  // namespace pmaf

#endif  // PMAF_CORE_CRYPTO_SEED_STORE_H_
