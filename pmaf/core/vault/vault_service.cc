/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

#include "brave/pmaf/core/vault/vault_service.h"

#include <string_view>
#include <utility>

#include "base/files/file_util.h"
#include "base/functional/bind.h"
#include "base/strings/utf_string_conversions.h"
#include "base/task/task_traits.h"
#include "base/task/thread_pool.h"
#include "base/time/time.h"
#include "components/password_manager/core/browser/password_form.h"
#include "components/password_manager/core/browser/password_store/login_database.h"
#include "components/password_manager/core/browser/password_store/login_database_async_helper.h"
#include "components/password_manager/core/browser/password_store/password_store_change.h"
#include "components/password_manager/core/browser/password_store/password_store_interface.h"
#include "components/password_manager/core/browser/password_store/stored_credential.h"
#include "components/sync/model/data_type_controller_delegate.h"
#include "components/sync/model/proxy_data_type_controller_delegate.h"
#include "components/sync/model/wipe_model_upon_sync_disabled_behavior.h"

namespace pmaf {
namespace {

using password_manager::LoginDatabase;
using password_manager::LoginDatabaseAsyncHelper;
using password_manager::StoredCredential;

base::Time FromMs(int64_t ms) {
  return ms == 0 ? base::Time() : base::Time::FromMillisecondsSinceUnixEpoch(ms);
}

int64_t ToMs(base::Time time) {
  return time.is_null() ? 0 : time.InMillisecondsSinceUnixEpoch();
}

std::string RealmForUrl(const std::string& url_spec) {
  GURL url(url_spec);
  if (!url.is_valid()) {
    return url_spec;
  }
  return url.DeprecatedGetOriginAsURL().spec();
}

StoredCredential ToCredential(const VaultEntry& entry) {
  StoredCredential cred;
  cred.scheme = password_manager::PasswordForm::Scheme::kHtml;
  cred.url = GURL(entry.url);
  cred.action = GURL(entry.action.empty() ? entry.url : entry.action);
  cred.signon_realm =
      entry.signon_realm.empty() ? RealmForUrl(entry.url) : entry.signon_realm;
  cred.username_value = entry.username;
  cred.password_value =
      password_manager::PasswordString(std::u16string(entry.password));
  if (!entry.note.empty()) {
    cred.SetPasswordNote(entry.note);
  }
  if (entry.created_ms) {
    cred.date_created = FromMs(entry.created_ms);
  }
  if (entry.modified_ms) {
    cred.date_password_modified = FromMs(entry.modified_ms);
  }
  if (entry.last_used_ms) {
    cred.date_last_used = FromMs(entry.last_used_ms);
  }
  return cred;
}

VaultEntry FromCredential(const StoredCredential& cred) {
  VaultEntry entry;
  if (cred.primary_key.has_value()) {
    entry.primary_key = cred.primary_key->value();
  }
  entry.signon_realm = cred.signon_realm;
  entry.url = cred.url.spec();
  entry.action = cred.action.spec();
  entry.username = cred.username_value;
  entry.password = cred.password_value.value();
  entry.note = cred.GetPasswordNote();
  entry.created_ms = ToMs(cred.date_created);
  entry.modified_ms = ToMs(cred.date_password_modified);
  entry.last_used_ms = ToMs(cred.date_last_used);
  return entry;
}

std::vector<VaultEntry> ToEntries(std::vector<StoredCredential>& creds) {
  std::vector<VaultEntry> out;
  out.reserve(creds.size());
  for (const auto& cred : creds) {
    out.push_back(FromCredential(cred));
  }
  return out;
}

bool HostMatches(const std::string& host_or_realm,
                 const StoredCredential& cred) {
  if (cred.signon_realm == host_or_realm) {
    return true;
  }
  GURL probe(host_or_realm);
  const std::string host =
      probe.is_valid() && !probe.host().empty()
          ? std::string(probe.host())
          : host_or_realm;
  return GURL(cred.signon_realm).host() == host;
}

}  // namespace

// static
bool VaultService::OpenHelperOnSequence(
    std::unique_ptr<password_manager::LoginDatabaseAsyncHelper>* storage,
    const base::FilePath& db_path,
    scoped_refptr<os_crypt_async::Encryptor> encryptor) {
  // The helper owns the LoginDatabase; it is created, initialized, and used
  // exclusively on the current sequence (its sequence checker binds there).
  auto helper = std::make_unique<LoginDatabaseAsyncHelper>(
      std::make_unique<LoginDatabase>(db_path, password_manager::kProfileStore),
      base::SequencedTaskRunner::GetCurrentDefault(),
      syncer::WipeModelUponSyncDisabledBehavior::kNever);
  helper->CreateSyncBackend();
  if (!helper->Initialize(
          base::RepeatingCallback<
              void(std::optional<password_manager::PasswordStoreChangeList>,
                   bool)>(),
          base::RepeatingClosure(),
          base::RepeatingCallback<void(password_manager::IsAccountStore)>(),
          std::move(encryptor))) {
    return false;
  }
  *storage = std::move(helper);
  return true;
}

// static
std::unique_ptr<VaultService> VaultService::Create(
    const base::FilePath& db_path,
    scoped_refptr<os_crypt_async::Encryptor> encryptor) {
  scoped_refptr<base::SequencedTaskRunner> task_runner =
      base::ThreadPool::CreateSequencedTaskRunner(
          {base::MayBlock(), base::TaskPriority::USER_VISIBLE,
           base::TaskShutdownBehavior::SKIP_ON_SHUTDOWN});

  auto service = std::unique_ptr<VaultService>(new VaultService(task_runner));
  service->encryptor_ = std::move(encryptor);
  service->db_path_ = db_path;

  base::WaitableEvent done;
  bool ok = false;
  task_runner->PostTask(
      FROM_HERE,
      base::BindOnce(
          [](std::unique_ptr<LoginDatabaseAsyncHelper>* storage,
             const base::FilePath& path,
             scoped_refptr<os_crypt_async::Encryptor> encryptor, bool* out,
             base::WaitableEvent* event) {
            *out = OpenHelperOnSequence(storage, path, std::move(encryptor));
            event->Signal();
          },
          &service->helper_, db_path, service->encryptor_, &ok, &done));
  done.Wait();
  if (!ok) {
    return nullptr;
  }
  return service;
}

VaultService::VaultService(
    scoped_refptr<base::SequencedTaskRunner> task_runner)
    : vault_task_runner_(std::move(task_runner)) {}

VaultService::~VaultService() {
  base::WaitableEvent done;
  vault_task_runner_->PostTask(
      FROM_HERE,
      base::BindOnce(
          [](std::unique_ptr<LoginDatabaseAsyncHelper>* storage,
             base::WaitableEvent* event) {
            storage->reset();
            event->Signal();
          },
          &helper_, &done));
  done.Wait();
}

template <typename ResultType, typename Functor>
ResultType VaultService::Call(Functor&& functor, ResultType failure_value) {
  ResultType result = failure_value;
  base::WaitableEvent done;
  vault_task_runner_->PostTask(
      FROM_HERE,
      base::BindOnce(
          [](LoginDatabaseAsyncHelper* helper, Functor functor,
             ResultType* out, base::WaitableEvent* event) {
            *out = functor(helper);
            event->Signal();
          },
          helper_.get(), std::forward<Functor>(functor), &result, &done));
  done.Wait();
  return result;
}

bool VaultService::AddEntry(VaultEntry& entry) {
  return Call<bool>(
      [&entry](LoginDatabaseAsyncHelper* helper) {
        StoredCredential cred = ToCredential(entry);
        auto result = helper->AddLogin(std::move(cred));
        if (!result.has_value() || !result->has_value() ||
            result->value().empty()) {
          return false;
        }
        for (const auto& change : result->value()) {
          if (change.type() == password_manager::PasswordStoreChange::ADD &&
              change.credential().primary_key.has_value()) {
            entry.primary_key = change.credential().primary_key->value();
            return true;
          }
        }
        return false;
      },
      false);
}

bool VaultService::UpdateEntry(const VaultEntry& entry) {
  return Call<bool>(
      [&entry](LoginDatabaseAsyncHelper* helper) {
        auto all = helper->GetAllLogins();
        if (!all.has_value()) {
          return false;
        }
        for (auto& cred : all.value()) {
          if (!cred.primary_key.has_value() ||
              cred.primary_key->value() != entry.primary_key) {
            continue;
          }
          // StoredCredential is move-only; mutate the fetched row in place so
          // bookkeeping we don't model (times_autofilled) is preserved.
          cred.url = GURL(entry.url);
          cred.action = GURL(entry.action.empty() ? entry.url : entry.action);
          cred.signon_realm = entry.signon_realm.empty()
                                  ? RealmForUrl(entry.url)
                                  : entry.signon_realm;
          cred.username_value = entry.username;
          cred.password_value =
              password_manager::PasswordString(std::u16string(entry.password));
          cred.SetPasswordNote(entry.note);
          cred.date_password_modified = base::Time::Now();
          if (entry.last_used_ms) {
            cred.date_last_used = FromMs(entry.last_used_ms);
          }
          auto result = helper->UpdateLogin(cred);
          return result.has_value() && result->has_value() &&
                 !result->value().empty();
        }
        return false;
      },
      false);
}

bool VaultService::RemoveEntry(int64_t primary_key) {
  return Call<bool>(
      [primary_key](LoginDatabaseAsyncHelper* helper) {
        auto all = helper->GetAllLogins();
        if (!all.has_value()) {
          return false;
        }
        for (auto& cred : all.value()) {
          if (!cred.primary_key.has_value() ||
              cred.primary_key->value() != primary_key) {
            continue;
          }
          auto result = helper->RemoveLogin(FROM_HERE, std::move(cred));
          return result.has_value() && result->has_value() &&
                 !result->value().empty();
        }
        return false;
      },
      false);
}

std::vector<VaultEntry> VaultService::ListEntries() {
  return Call<std::vector<VaultEntry>>(
      [](LoginDatabaseAsyncHelper* helper) {
        auto creds = helper->GetAllLogins();
        if (!creds.has_value()) {
          return std::vector<VaultEntry>();
        }
        return ToEntries(creds.value());
      },
      {});
}

std::vector<VaultEntry> VaultService::QueryByOrigin(
    const std::string& host_or_realm) {
  return Call<std::vector<VaultEntry>>(
      [&host_or_realm](LoginDatabaseAsyncHelper* helper) {
        auto creds = helper->GetAllLogins();
        if (!creds.has_value()) {
          return std::vector<VaultEntry>();
        }
        std::vector<VaultEntry> out;
        for (const auto& cred : creds.value()) {
          if (HostMatches(host_or_realm, cred)) {
            out.push_back(FromCredential(cred));
          }
        }
        return out;
      },
      {});
}

std::vector<VaultEntry> VaultService::Search(const std::u16string& needle) {
  return Call<std::vector<VaultEntry>>(
      [&needle](LoginDatabaseAsyncHelper* helper) {
        auto creds = helper->GetAllLogins();
        if (!creds.has_value()) {
          return std::vector<VaultEntry>();
        }
        std::string lower_needle =
            base::ToLowerASCII(base::UTF16ToUTF8(needle));
        std::vector<VaultEntry> out;
        for (const auto& cred : creds.value()) {
          std::string hay = base::ToLowerASCII(base::UTF16ToUTF8(
              cred.username_value + u" " +
              base::UTF8ToUTF16(cred.signon_realm) + u" " +
              base::ASCIIToUTF16(cred.url.spec())));
          if (hay.find(lower_needle) != std::string::npos) {
            out.push_back(FromCredential(cred));
          }
        }
        return out;
      },
      {});
}

void VaultService::TouchEntry(int64_t primary_key) {
  // Usage statistics are not tracked yet; kept as a cheap no-op so callers in
  // the autofill path stay valid.
  (void)primary_key;
}

bool VaultService::ResetAndRecreate() {
  // The helper's DeleteAndRecreateDatabaseFile is not reachable from outside;
  // destroy the helper (DB closed), delete the files, and open a fresh one on
  // the same sequence.
  base::WaitableEvent done;
  bool ok = false;
  vault_task_runner_->PostTask(
      FROM_HERE,
      base::BindOnce(
          [](VaultService* self, bool* out, base::WaitableEvent* event) {
            self->helper_.reset();
            bool removed = true;
            for (const base::FilePath& path :
                 {self->db_path_, self->db_path_.InsertBeforeExtensionASCII(
                                      "-journal"),
                  self->db_path_.InsertBeforeExtensionASCII("-wal"),
                  self->db_path_.InsertBeforeExtensionASCII("-shm")}) {
              if (base::PathExists(path) && !base::DeleteFile(path)) {
                removed = false;
              }
            }
            *out = removed &&
                   OpenHelperOnSequence(&self->helper_, self->db_path_,
                                        self->encryptor_);
            event->Signal();
          },
          base::Unretained(this), &ok, &done));
  done.Wait();
  return ok;
}

std::unique_ptr<syncer::DataTypeControllerDelegate>
VaultService::CreatePasswordSyncControllerDelegate() {
  // The provider runs lazily on the vault sequence; the helper outlives the
  // sync service, so `base::Unretained` is safe (same pattern as
  // PasswordStoreBuiltInBackend::CreateSyncControllerDelegate).
  return std::make_unique<syncer::ProxyDataTypeControllerDelegate>(
      vault_task_runner_,
      base::BindRepeating(&LoginDatabaseAsyncHelper::GetSyncControllerDelegate,
                          base::Unretained(helper_.get())));
}

}  // namespace pmaf
