/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

#ifndef PMAF_CORE_VAULT_VAULT_SERVICE_H_
#define PMAF_CORE_VAULT_VAULT_SERVICE_H_

#include <stdint.h>

#include <memory>
#include <string>
#include <vector>

#include "base/files/file_path.h"
#include "base/memory/ref_counted.h"
#include "base/memory/scoped_refptr.h"
#include "base/synchronization/waitable_event.h"
#include "base/task/sequenced_task_runner.h"

namespace os_crypt_async {
class Encryptor;
}  // namespace os_crypt_async

namespace password_manager {
class LoginDatabase;
class LoginDatabaseAsyncHelper;
}  // namespace password_manager

namespace syncer {
class DataTypeControllerDelegate;
}  // namespace syncer

namespace pmaf {

// A vault credential, in the form the app layer (JNI/Java) consumes.
// Strings are UTF-16-safe to round-trip through jstring.
struct VaultEntry {
  int64_t primary_key = -1;
  std::string signon_realm;
  std::string url;
  std::string action;
  std::u16string username;
  std::u16string password;
  std::u16string note;
  int64_t created_ms = 0;
  int64_t modified_ms = 0;
  int64_t last_used_ms = 0;
};

// Owns the LoginDatabase and serializes every access onto one dedicated
// sequence (sql::Database is sequence-bound). JNI callers may use the
// synchronous API; calls block on an event until the vault sequence has
// performed the operation, and never run database code on the caller's
// thread.
class VaultService {
 public:
  // Opens (creating on first run) the database at |db_path|, using
  // |encryptor| for password encryption (required on M159+). Must be called
  // once before any other method. The database lives inside a
  // LoginDatabaseAsyncHelper, so the PASSWORDS sync bridge can attach to the
  // same store (see CreatePasswordSyncControllerDelegate()).
  static std::unique_ptr<VaultService> Create(
      const base::FilePath& db_path,
      scoped_refptr<os_crypt_async::Encryptor> encryptor);

  ~VaultService();

  VaultService(const VaultService&) = delete;
  VaultService& operator=(const VaultService&) = delete;

  // All of the below are thread-safe: they post to the vault sequence and
  // wait. Return false / empty on storage failure.
  bool AddEntry(VaultEntry& entry);                 // fills entry.primary_key
  bool UpdateEntry(const VaultEntry& entry);
  bool RemoveEntry(int64_t primary_key);
  std::vector<VaultEntry> ListEntries();
  // Entries whose signon realm host matches |host_or_signon_realm|
  // (exact realm string first, then host compare).
  std::vector<VaultEntry> QueryByOrigin(const std::string& host_or_realm);
  std::vector<VaultEntry> Search(const std::u16string& needle);
  // Records last-used time after a fill (Phase 3); best-effort.
  void TouchEntry(int64_t primary_key);

  // Deletes the database file and recreates it empty ("resync from scratch"
  // escape hatch, also used by tests).
  bool ResetAndRecreate();

  const scoped_refptr<base::SequencedTaskRunner>& vault_task_runner() const {
    return vault_task_runner_;
  }

  // Controller delegate for the PASSWORDS data type, backed by the same
  // helper/database that serves the UI. The returned proxy posts to the
  // vault sequence, so the sync manager may call it from anywhere while the
  // bridge and the database stay on that sequence.
  std::unique_ptr<syncer::DataTypeControllerDelegate>
  CreatePasswordSyncControllerDelegate();

  // Exposes the in-process helper (never null once Create() succeeded).
  // Owned here; outlives the sync service.
  password_manager::LoginDatabaseAsyncHelper* helper() const {
    return helper_.get();
  }

 private:
  VaultService(scoped_refptr<base::SequencedTaskRunner> task_runner);

  template <typename ResultType, typename Functor>
  ResultType Call(Functor&& functor, ResultType failure_value);

  // Creates + initializes the helper on the vault sequence (the calling
  // sequence binds the helper's sequence checker). Returns success.
  static bool OpenHelperOnSequence(
      std::unique_ptr<password_manager::LoginDatabaseAsyncHelper>* storage,
      const base::FilePath& db_path,
      scoped_refptr<os_crypt_async::Encryptor> encryptor);

  base::FilePath db_path_;

  scoped_refptr<base::SequencedTaskRunner> vault_task_runner_;
  scoped_refptr<os_crypt_async::Encryptor> encryptor_;
  std::unique_ptr<password_manager::LoginDatabaseAsyncHelper> helper_;
};

}  // namespace pmaf

#endif  // PMAF_CORE_VAULT_VAULT_SERVICE_H_
