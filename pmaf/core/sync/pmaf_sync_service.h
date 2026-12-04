/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

#ifndef PMAF_CORE_SYNC_PMAF_SYNC_SERVICE_H_
#define PMAF_CORE_SYNC_PMAF_SYNC_SERVICE_H_

#include <memory>
#include <string>

#include "base/files/file_path.h"
#include "base/memory/raw_ptr.h"
#include "base/memory/scoped_refptr.h"
#include "base/task/sequenced_task_runner.h"
#include "base/threading/thread.h"
#include "base/time/time.h"
#include "components/sync/service/sync_service_observer.h"

class PrefService;

namespace base {
class SequencedTaskRunner;
}  // namespace base

namespace brave_sync {
class Prefs;
}  // namespace brave_sync

namespace network_time {
class NetworkTimeTracker;
}  // namespace network_time

namespace network {
class NetworkConnectionTracker;
class SharedURLLoaderFactory;
}  // namespace network

namespace os_crypt_async {
class OSCryptAsync;
}  // namespace os_crypt_async

namespace browser_sync {
class SyncEngineFactoryImpl;
}  // namespace browser_sync

namespace syncer {
class BraveSyncServiceImpl;
class DataTypeControllerDelegate;
class DataTypeStoreServiceImpl;
class DeviceInfoSyncClient;
class DeviceInfoSyncService;
class DeviceInfoSyncServiceImpl;
class LocalDeviceInfoProviderImpl;
class SyncClient;
class SyncInvalidationsService;
class SyncService;
}  // namespace syncer

namespace trusted_vault {
class TrustedVaultClient;
}  // namespace trusted_vault

namespace pmaf {

class PmafNetwork;
class VaultService;

// Owns everything the Chromium/Brave sync engine needs without a Chrome
// Profile: persistent prefs, NetworkTimeTracker, device-info services, the
// syncable-data store, a SyncEngineFactoryImpl, and BraveSyncServiceImpl
// itself. Every member lives (created, used, destroyed) on one dedicated
// sequence hosted on `sync_thread_`; the public API is thread-safe and
// marshals there, blocking for synchronous results (JNI-friendliness, same
// pattern as VaultService).
//
// Auth is Brave seeded-key auth: SyncAuthManager runs with a null
// IdentityManager (guarded in brave/chromium_src), the chain seed lives in
// brave_sync::Prefs encrypted with the app OSCryptAsync key, and signing keys
// derive from it (BraveSyncAuthManager). The PASSWORDS bridge attaches to the
// same LoginDatabaseAsyncHelper the vault UI uses, so synced credentials land
// in the user-visible vault.
class PmafSyncService : public syncer::SyncServiceObserver {
 public:
  struct Options {
    base::FilePath data_dir;   // sync metadata + prefs live here
    base::FilePath vault_path;  // the LoginDatabase path (informational)
    raw_ptr<VaultService> vault = nullptr;          // must outlive
    raw_ptr<PmafNetwork> network = nullptr;         // must outlive
    base::FilePath os_key_path;                     // Keystore-encrypted at-rest key file
    std::string device_name;
    std::string version = "0.1.0";
  };

  // Thread-safe factory: starts the sync thread and builds the stack on it.
  // Returns null when the network stack or the engine could not be created.
  static std::unique_ptr<PmafSyncService> Create(const Options& options);

  ~PmafSyncService() override;

  PmafSyncService(const PmafSyncService&) = delete;
  PmafSyncService& operator=(const PmafSyncService&) = delete;

  // Joins (or re-joins) an existing chain with the 24/25 seed words. The seed
  // is handed to the engine (BraveSyncServiceImpl::SetSyncCode), which stores
  // it Keystore-encrypted in prefs and derives all keys from it. Idempotent.
  bool JoinChain(const std::string& seed_words);

  // Leaves the chain: engine stopped + all sync data (including the local
  // copy of synced passwords) reset. The seed pref is cleared.
  void LeaveChain();

  // JSON status blob for the app layer: joined / engine state / last sync /
  // device GUID.
  std::string status_json();

  bool engine_initialized();

  // syncer::SyncServiceObserver (fires on the sync sequence).
  void OnStateChanged(syncer::SyncService* sync) override;
  void OnSyncCycleCompleted(syncer::SyncService* sync) override;
  void OnSyncShutdown(syncer::SyncService* sync) override;

  // The sequence every sync component lives on (for app-side marshalling).
  scoped_refptr<base::SequencedTaskRunner> sync_task_runner() const {
    return sync_thread_.task_runner();
  }

  // The Keystore-backed OSCryptAsync, created on the sync sequence; any
  // GetInstance call must therefore run on sync_task_runner().
  raw_ptr<os_crypt_async::OSCryptAsync> os_crypt() const {
    return os_crypt_.get();
  }

  // Attaches the vault (its pointer is read lazily at engine start).
  void SetVault(VaultService* vault);

 private:
  explicit PmafSyncService(const Options& options);

  // Runs on the sync sequence (ctor/join/leave all marshalled there).
  bool StartOnSyncThread();
  bool JoinChainOnSyncThread(const std::string& seed_words);
  void LeaveChainOnSyncThread();
  std::string StatusJsonOnSyncThread();
  bool EngineInitializedOnSyncThread();

  // Declared first, so destroyed last: everything else is bound to it and
  // must die before the thread joins.
  base::Thread sync_thread_;


  // All members below are bound to the sync sequence.
  Options options_;
  std::unique_ptr<os_crypt_async::OSCryptAsync> os_crypt_;
  std::unique_ptr<PrefService> pref_service_;
  std::unique_ptr<network_time::NetworkTimeTracker> network_time_tracker_;
  std::unique_ptr<trusted_vault::TrustedVaultClient> trusted_vault_client_;
  std::unique_ptr<syncer::SyncInvalidationsService> invalidations_service_;
  std::unique_ptr<network::NetworkConnectionTracker> connection_tracker_;
  scoped_refptr<network::SharedURLLoaderFactory> sequence_local_factory_;
  std::unique_ptr<syncer::DataTypeStoreServiceImpl> store_service_;
  std::unique_ptr<syncer::DeviceInfoSyncClient> device_info_client_;
  std::unique_ptr<syncer::LocalDeviceInfoProviderImpl> local_device_info_;
  std::unique_ptr<syncer::DeviceInfoSyncServiceImpl> device_info_service_;
  std::unique_ptr<browser_sync::SyncEngineFactoryImpl> engine_factory_;
  std::unique_ptr<syncer::SyncClient> sync_client_;
  std::unique_ptr<syncer::BraveSyncServiceImpl> sync_service_;
  bool initialized_ = false;
  bool engine_ready_ = false;
  int64_t last_cycle_ms_ = 0;
};

}  // namespace pmaf

#endif  // PMAF_CORE_SYNC_PMAF_SYNC_SERVICE_H_
