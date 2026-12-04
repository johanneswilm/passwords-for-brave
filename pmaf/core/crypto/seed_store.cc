/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

#include "brave/pmaf/core/crypto/seed_store.h"

#include <utility>
#include <vector>

#include "base/files/file.h"
#include "base/files/file_util.h"
#include "base/strings/string_util.h"
#include "brave/pmaf/core/crypto/keystore.h"

namespace pmaf {

SeedStore::SeedStore(const base::FilePath& path) : path_(path) {}

SeedStore::~SeedStore() = default;

base::expected<void, std::string> SeedStore::Save(
    const std::string& seed_words) {
  std::string trimmed;
  base::TrimWhitespaceASCII(seed_words, base::TRIM_ALL, &trimmed);
  if (trimmed.empty()) {
    return base::unexpected("empty seed");
  }
  std::vector<uint8_t> plaintext(trimmed.begin(), trimmed.end());
  auto wrapped = EncryptWithKeystore(plaintext);
  if (!wrapped.has_value()) {
    return base::unexpected(wrapped.error());
  }
  const std::string_view data(reinterpret_cast<const char*>(wrapped->data()),
                              wrapped->size());
  if (!base::WriteFile(path_, data)) {
    return base::unexpected("cannot write seed file");
  }
  return {};
}

base::expected<std::string, std::string> SeedStore::Load() {
  std::string wrapped_text;
  if (!base::ReadFileToString(path_, &wrapped_text)) {
    return base::unexpected("no seed file");
  }
  std::vector<uint8_t> wrapped(wrapped_text.begin(), wrapped_text.end());
  auto plaintext = DecryptWithKeystore(wrapped);
  if (!plaintext.has_value()) {
    return base::unexpected(plaintext.error());
  }
  return base::ok(std::string(plaintext->begin(), plaintext->end()));
}

bool SeedStore::HasSeed() {
  return base::PathExists(path_);
}

base::expected<void, std::string> SeedStore::Clear() {
  if (!HasSeed()) {
    return {};
  }
  if (!base::DeleteFile(path_)) {
    return base::unexpected("cannot delete seed file");
  }
  return {};
}

}  // namespace pmaf
