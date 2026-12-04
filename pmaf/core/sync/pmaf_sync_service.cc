/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

#include "brave/pmaf/core/sync/pmaf_sync_service.h"

#include <utility>
#include <vector>

#include "base/base64.h"
#include "base/uuid.h"
#include "base/observer_list.h"
#include "base/functional/bind.h"
#include "base/json/json_writer.h"
#include "base/logging.h"
#include "base/memory/raw_ptr.h"
#include "base/synchronization/waitable_event.h"
#include "base/system/sys_info.h"
#include "base/task/task_traits.h"
#include "base/task/thread_pool.h"
#include "base/time/clock.h"
#include "base/time/default_tick_clock.h"
#include "base/time/time.h"
#include "base/values.h"
#include "base/version_info/channel.h"
#include "brave/components/brave_sync/brave_sync_prefs.h"
#include "brave/components/brave_sync/network_time_helper.h"
#include "brave/pmaf/core/crypto/keystore_key_provider.h"
#include "brave/pmaf/core/sync/pmaf_network.h"
#include "brave/pmaf/core/vault/vault_service.h"
#include "build/build_config.h"
#include "components/browser_sync/sync_engine_factory_impl.h"
#include "components/network_time/network_time_tracker.h"
#include "components/os_crypt/async/browser/os_crypt_async.h"
#include "components/password_manager/core/browser/sync/password_data_type_controller.h"
#include "components/prefs/json_pref_store.h"
#include "components/prefs/pref_registry_simple.h"
#include "components/prefs/pref_service.h"
#include "components/prefs/pref_service_factory.h"
#include "components/sync/base/extensions_activity.h"
#include "components/sync/base/pref_names.h"
#include "components/sync/base/user_selectable_type.h"
#include "components/sync/model/data_type_store_service_impl.h"
#include "components/sync/model/forwarding_data_type_controller_delegate.h"
#include "components/sync_device_info/device_info.h"
#include "components/sync/service/data_type_controller.h"
#include "components/sync/service/data_type_manager_observer.h"
#include "components/sync/service/device_statistics_scheduler.h"
#include "components/sync/service/sync_client.h"
#include "components/sync/service/sync_prefs.h"
#include "components/sync/service/sync_service_impl.h"
#include "components/sync/invalidations/sync_invalidations_service.h"
#include "components/sync/invalidations/fcm_registration_token_observer.h"
#include "components/sync/invalidations/interested_data_types_handler.h"
#include "components/sync/invalidations/invalidations_listener.h"
#include "components/sync/base/data_type.h"
#include "components/sync/engine/net/http_bridge.h"
#include "components/sync/service/data_type_manager.h"
#include "components/sync/service/sync_engine_factory.h"
#include "components/sync/service/sync_engine_factory.h"
#include "components/sync/service/sync_service.h"
#include "components/sync/service/sync_user_settings.h"
#include "components/sync/service/data_type_local_data_batch_uploader.h"
#include "components/signin/public/base/gaia_id_hash.h"
#include "components/sync/service/glue/sync_transport_data_prefs.h"
#include "components/sync_device_info/device_info_prefs.h"
#include "components/sync_device_info/device_info_sync_client.h"
#include "components/sync_device_info/device_info_sync_service.h"
#include "components/sync_device_info/device_info_sync_service_impl.h"
#include "components/sync_device_info/local_device_info_provider_impl.h"
#include "components/trusted_vault/trusted_vault_client.h"
#include "brave/components/sync/service/brave_sync_service_impl.h"
#include "brave/components/sync/service/sync_service_impl_delegate.h"
#include "services/network/public/cpp/network_connection_tracker.h"
#include "url/gurl.h"

namespace pmaf {
namespace {

using syncer::DataTypeController;

// SyncInvalidationsService without FCM/GCM: the app never receives push
// invalidations; the engine and device-info service only need the object to
// exist, observers to register, and interested-types bookkeeping.
class PmafInvalidationsService final : public syncer::SyncInvalidationsService {
 public:
  PmafInvalidationsService() = default;

  void StartListening() override {}
  void StopListening() override {}
  void StopListeningPermanently() override {}

  void AddListener(syncer::InvalidationsListener* listener) override {
    listeners_.insert(listener);
  }
  bool HasListener(syncer::InvalidationsListener* listener) override {
    return listeners_.contains(listener);
  }
  void RemoveListener(syncer::InvalidationsListener* listener) override {
    listeners_.erase(listener);
  }

  void AddTokenObserver(
      syncer::FCMRegistrationTokenObserver* observer) override {
    token_observers_.AddObserver(observer);
  }
  void RemoveTokenObserver(
      syncer::FCMRegistrationTokenObserver* observer) override {
    token_observers_.RemoveObserver(observer);
  }

  // nullopt = invalidations disabled; an empty string would hit a DCHECK in
  // SyncEngineImpl::UpdateStandaloneInvalidationsState().
  std::optional<std::string> GetFCMRegistrationToken() const override {
    return std::nullopt;
  }

  void SetInterestedDataTypesHandler(
      syncer::InterestedDataTypesHandler* handler) override {
    handler_ = handler;
  }
  std::optional<syncer::DataTypeSet> GetInterestedDataTypes() const override {
    return interested_data_types_;
  }
  void SetInterestedDataTypes(const syncer::DataTypeSet& data_types) override {
    interested_data_types_ = data_types;
  }
  void SetCommittedAdditionalInterestedDataTypesCallback(
      InterestedDataTypesAppliedCallback callback) override {
    committed_callback_ = std::move(callback);
  }

  void Shutdown() override {}

 private:
  std::set<base::raw_ptr<syncer::InvalidationsListener>> listeners_;
  base::ObserverList<syncer::FCMRegistrationTokenObserver> token_observers_;
  base::raw_ptr<syncer::InterestedDataTypesHandler> handler_ = nullptr;
  std::optional<syncer::DataTypeSet> interested_data_types_;
  InterestedDataTypesAppliedCallback committed_callback_;
};

// TrustedVaultClient with no security domain: seeded Brave auth never uses
// trusted vault keys; the engine just needs the object to exist.
class PmafTrustedVaultClient final : public trusted_vault::TrustedVaultClient {
 public:
  void AddObserver(Observer* observer) override {}
  void RemoveObserver(Observer* observer) override {}
  void FetchKeys(const CoreAccountInfo& account_info,
                 base::OnceCallback<void(const std::vector<std::vector<
                     uint8_t>>&)> cb) override {
    std::move(cb).Run({});
  }
  void MarkLocalKeysAsStale(const CoreAccountInfo& account_info,
                            base::OnceCallback<void(bool)> cb) override {
    std::move(cb).Run(false);
  }
  void StoreKeys(
      const GaiaId& gaia_id,
      const std::vector<std::vector<uint8_t>>& keys,
      int last_key_version,
      std::optional<trusted_vault::TrustedVaultUserActionTriggerForUMA>
          trigger) override {}
  void GetIsRecoverabilityDegraded(
      const CoreAccountInfo& account_info,
      base::OnceCallback<void(bool)> cb) override {
    std::move(cb).Run(false);
  }
  void AddTrustedRecoveryMethod(const GaiaId& gaia_id,
                                const std::vector<uint8_t>& public_key,
                                int method_type_hint,
                                base::OnceCallback<void(bool)> cb) override {
    std::move(cb).Run(false);
  }
  void CanEnroll(const CoreAccountInfo& account_info,
                 base::OnceCallback<void(bool)> cb) override {
    std::move(cb).Run(false);
  }
  void Enroll(const CoreAccountInfo& account_info,
              base::OnceCallback<void(const std::vector<uint8_t>&, int)>
                  cb) override {
    std::move(cb).Run({}, -1);
  }
  void ClearLocalDataForAccount(const CoreAccountInfo& account_info) override {
  }
};

// DeviceInfoSyncClient: every Chrome-only feature (tab sharing, promos,
// phone-as-security-key, Glic, personal context) is off; the device id is a
// stable per-install GUID persisted in the app's prefs.
class PmafDeviceInfoSyncClient final : public syncer::DeviceInfoSyncClient {
 public:
  explicit PmafDeviceInfoSyncClient(std::string scoped_device_id)
      : scoped_device_id_(std::move(scoped_device_id)) {}

  std::string GetSigninScopedDeviceId() const override {
    return scoped_device_id_;
  }
  syncer::DeviceInfo::SendTabReceivingType GetSendTabToSelfReceivingType()
      const override {
    return syncer::DeviceInfo::SendTabReceivingType::kChromeOrUnspecified;
  }
  std::optional<syncer::DeviceInfo::SharingInfo> GetLocalSharingInfo()
      const override {
    return std::nullopt;
  }
  std::optional<std::string> GetFCMRegistrationToken() const override {
    return std::string();
  }
  std::optional<syncer::DataTypeSet> GetInterestedDataTypes() const override {
    return std::nullopt;
  }
  syncer::DeviceInfo::PhoneAsASecurityKeyInfo::StatusOrInfo
  GetPhoneAsASecurityKeyInfo() const override {
    return syncer::DeviceInfo::PhoneAsASecurityKeyInfo::NoSupport{};
  }
  bool IsUmaEnabledOnCrOSDevice() const override { return false; }
  bool GetDesktopToIOSPromoReceivingEnabled() const override { return false; }
  ::MobilePromoOnDesktopPromoTypeSet
  GetDesktopToIOSPromoReceivingTypes() const override {
    return {};
  }
  syncer::DeviceInfo::GlicExperimentalTriggeringState
  GetGlicExperimentalTriggeringState() const override {
    return syncer::DeviceInfo::GlicExperimentalTriggeringState::kUnavailable;
  }
  std::optional<int> GetGlicExperimentalTriggeringVersion() const override {
    return std::nullopt;
  }
  base::flat_set<std::string> GetGlicExperimentalTriggeringCapabilities()
      const override {
    return {};
  }
  syncer::DeviceInfo::PersonalContextInfo::StatusOrInfo
  GetLocalPersonalContextInfo() const override {
    return syncer::DeviceInfo::PersonalContextInfo::NotEligible{};
  }

 private:
  std::string scoped_device_id_;
};

// No-op BraveSyncServiceImplDelegate: no history service, no device observer.
class PmafSyncServiceImplDelegate final
    : public syncer::SyncServiceImplDelegate {
 public:
  void SuspendDeviceObserverForOwnReset() override {}
  void ResumeDeviceObserver() override {}
  void SetLocalDeviceAppearedCallback(
      base::OnceCallback<void()> local_device_appeared_callback) override {
    std::move(local_device_appeared_callback).Run();
  }
  void GetKnownToSyncHistoryCount(
      base::OnceCallback<void(std::pair<bool, int>)> callback) override {
    std::move(callback).Run({false, 0});
  }
};

// syncer::SyncClient without a Profile. Everything is owned by
// PmafSyncService and outlives the engine.
class PmafSyncClient final : public syncer::SyncClient {
 public:
  PmafSyncClient(const PmafSyncService::Options& options,
                 PrefService* pref_service,
                 network_time::NetworkTimeTracker* network_time_tracker,
                 trusted_vault::TrustedVaultClient* trusted_vault_client,
                 syncer::SyncInvalidationsService* invalidations_service)
      : options_(options),
        pref_service_(pref_service),
        network_time_tracker_(network_time_tracker),
        trusted_vault_client_(trusted_vault_client),
        invalidations_service_(invalidations_service) {}

  PrefService* GetPrefService() override { return pref_service_; }
  // Null: seeded Brave key-pair auth, no Chrome sign-in stack (the
  // IdentityManager dereferences are guarded in brave/chromium_src).
  signin::IdentityManager* GetIdentityManager() override { return nullptr; }
  network_time::NetworkTimeTracker* GetNetworkTimeTracker() override {
    return network_time_tracker_;
  }
  base::FilePath GetLocalSyncBackendFolder() override {
    return options_.data_dir;
  }
  syncer::SyncInvalidationsService* GetSyncInvalidationsService() override {
    return invalidations_service_;
  }
  trusted_vault::TrustedVaultClient* GetTrustedVaultClient() override {
    return trusted_vault_client_;
  }
  scoped_refptr<syncer::ExtensionsActivity> GetExtensionsActivity() override {
    return extensions_activity_;
  }
  syncer::SyncEngineFactory* GetSyncEngineFactory() override {
    return engine_factory_;
  }
  bool IsCustomPassphraseAllowed() override { return true; }
  void RegisterTrustedVaultAutoUpgradeSyntheticFieldTrial(
      const syncer::TrustedVaultAutoUpgradeSyntheticFieldTrialGroup& group)
      override {}
  bool IsMetricsAndCrashReportingEnabled() override { return false; }

  void set_engine_factory(browser_sync::SyncEngineFactoryImpl* engine_factory) {
    engine_factory_ = engine_factory;
  }

 private:
  PmafSyncService::Options options_;
  raw_ptr<PrefService> pref_service_;
  raw_ptr<network_time::NetworkTimeTracker> network_time_tracker_;
  raw_ptr<trusted_vault::TrustedVaultClient> trusted_vault_client_;
  raw_ptr<syncer::SyncInvalidationsService> invalidations_service_;
  raw_ptr<browser_sync::SyncEngineFactoryImpl> engine_factory_ = nullptr;
  scoped_refptr<syncer::ExtensionsActivity> extensions_activity_ =
      base::MakeRefCounted<syncer::ExtensionsActivity>();
};

}  // namespace

// static
std::unique_ptr<PmafSyncService> PmafSyncService::Create(
    const Options& options) {
  if (!options.network || !options.network->started()) {
    return nullptr;
  }
  auto service = std::unique_ptr<PmafSyncService>(new PmafSyncService(options));
  bool started = false;
  base::WaitableEvent done;
  service->sync_thread_.task_runner()->PostTask(
      FROM_HERE,
      base::BindOnce(
          [](PmafSyncService* self, bool* out, base::WaitableEvent* event) {
            *out = self->StartOnSyncThread();
            event->Signal();
          },
          base::Unretained(service.get()), &started, &done));
  done.Wait();
  if (!started) {
    return nullptr;
  }
  return service;
}

void PmafSyncService::SetVault(VaultService* vault) {
  options_.vault = vault;
}

PmafSyncService::PmafSyncService(const Options& options)
    : sync_thread_("PmafSync"), options_(options) {
  CHECK(sync_thread_.StartWithOptions(
      base::Thread::Options(base::MessagePumpType::DEFAULT, 0)));
}

PmafSyncService::~PmafSyncService() {
  // Tear everything down on the sync sequence, then join the thread.
  base::WaitableEvent done;
  sync_thread_.task_runner()->PostTask(
      FROM_HERE,
      base::BindOnce(
          [](PmafSyncService* self, base::WaitableEvent* event) {
            brave_sync::NetworkTimeHelper::GetInstance()->Shutdown();
            if (self->sync_service_) {
              self->sync_service_->Shutdown();
              self->sync_service_.reset();
            }
            if (self->device_info_service_) {
              self->device_info_service_->Shutdown();
              self->device_info_service_.reset();
            }
            self->engine_factory_.reset();
            self->local_device_info_.reset();
            self->device_info_client_.reset();
            self->store_service_.reset();
            self->invalidations_service_.reset();
            self->trusted_vault_client_.reset();
            self->network_time_tracker_.reset();
            self->sync_client_.reset();
            self->pref_service_.reset();
            event->Signal();
          },
          base::Unretained(this), &done));
  done.Wait();
}

bool PmafSyncService::StartOnSyncThread() {
  // This app registers only the passwords data type; without this, Brave's
  // seed handler selects bookmarks/AI-chat types and the registered-types
  // DCHECK in SyncUserSettingsImpl::SetSelectedTypes aborts on join.
  syncer::BraveSyncServiceImpl::SetStandalonePasswordsOnlyDefaults(true);
  DCHECK(sync_thread_.task_runner()->RunsTasksInCurrentSequence());

  // ---- Prefs ----------------------------------------------------------
  auto registry = base::MakeRefCounted<PrefRegistrySimple>();
  syncer::SyncPrefs::RegisterProfilePrefs(registry.get());
  syncer::SyncTransportDataPrefs::RegisterProfilePrefs(registry.get());
  syncer::DeviceStatisticsScheduler::RegisterProfilePrefs(registry.get());
  network_time::NetworkTimeTracker::RegisterPrefs(registry.get());
  syncer::DeviceInfoPrefs::RegisterProfilePrefs(registry.get());
  brave_sync::Prefs::RegisterProfilePrefs(registry.get());
  registry->RegisterStringPref("pmaf.device_id_b64", std::string());

  const base::FilePath prefs_path =
      options_.data_dir.Append("pmaf_prefs.json");
  auto pref_store = base::MakeRefCounted<JsonPrefStore>(prefs_path);
  pref_store->ReadPrefs();
  PrefServiceFactory pref_service_factory;
  pref_service_factory.set_user_prefs(pref_store);
  pref_service_ = pref_service_factory.Create(std::move(registry));
  // The engine must take the *server-sync* path (Brave relay); the upstream
  // local-sync-backend mode would talk to a local folder instead.
  pref_service_->SetBoolean(syncer::prefs::kEnableLocalSyncBackend, false);

  // Stable per-install device id.
  std::string device_id;
  const std::string device_id_b64 =
      pref_service_->GetString("pmaf.device_id_b64");
  if (!base::Base64Decode(device_id_b64, &device_id) || device_id.empty()) {
    device_id = base::Uuid::GenerateRandomV4().AsLowercaseString();
    pref_service_->SetString("pmaf.device_id_b64",
                             base::Base64Encode(device_id));
  }

  // ---- Network-dependent services -------------------------------------
  // Keystore-backed at-rest encryption. Created here so its sequence
  // checker is bound to the sync sequence: BraveSyncServiceImpl's ctor
  // calls OSCryptAsync::GetInstance() on this same sequence.
  {
    std::vector<std::pair<os_crypt_async::OSCryptAsync::Precedence,
                          std::unique_ptr<os_crypt_async::KeyProvider>>>
        providers;
    providers.emplace_back(
        os_crypt_async::OSCryptAsync::Precedence(0),
        std::make_unique<pmaf::KeystoreKeyProvider>(options_.os_key_path));
    os_crypt_ = std::make_unique<os_crypt_async::OSCryptAsync>(
        std::move(providers));
  }
  // Sequence-local factory: the shared wrapper's remote lives on the
  // network sequence; cloning it from here would trip mojo's sequence DCHECK.
  sequence_local_factory_ =
      options_.network->CreateSequenceLocalSharedURLLoaderFactory();
  network_time_tracker_ = std::make_unique<network_time::NetworkTimeTracker>(
      std::make_unique<base::DefaultClock>(),
      std::make_unique<base::DefaultTickClock>(), pref_service_.get(),
      sequence_local_factory_,
      network_time::NetworkTimeTracker::FETCHES_IN_BACKGROUND_AND_ON_DEMAND);
  brave_sync::NetworkTimeHelper::GetInstance()->SetNetworkTimeTracker(
      network_time_tracker_.get(), sync_thread_.task_runner());

  // ---- Sync plumbing ---------------------------------------------------
  invalidations_service_ = std::make_unique<PmafInvalidationsService>();
  trusted_vault_client_ = std::make_unique<PmafTrustedVaultClient>();

  store_service_ = std::make_unique<syncer::DataTypeStoreServiceImpl>(
      options_.data_dir.Append("sync_data"), pref_service_.get());

  std::string version =
      options_.version.empty() ? std::string("0.1.0") : options_.version;
  device_info_client_ =
      std::make_unique<PmafDeviceInfoSyncClient>(std::move(device_id));
  local_device_info_ = std::make_unique<syncer::LocalDeviceInfoProviderImpl>(
      version_info::Channel::UNKNOWN, version,
      device_info_client_.get());
  auto device_info_prefs = std::make_unique<syncer::DeviceInfoPrefs>(
      pref_service_.get(), base::DefaultClock::GetInstance());
  device_info_service_ = std::make_unique<syncer::DeviceInfoSyncServiceImpl>(
      store_service_->GetStoreFactory(), std::move(local_device_info_),
      std::move(device_info_prefs), std::move(device_info_client_),
      invalidations_service_.get(),
      base::SequencedTaskRunner::GetCurrentDefault());

  sync_client_ = std::make_unique<PmafSyncClient>(
      options_, pref_service_.get(), network_time_tracker_.get(),
      trusted_vault_client_.get(), invalidations_service_.get());

  syncer::SyncServiceImpl::InitParams init_params;
  // The engine factory below needs the client after ownership moves into
  // SyncServiceImpl; keep a raw handle.
  raw_ptr<syncer::SyncClient> sync_client = sync_client_.get();
  init_params.sync_client = std::move(sync_client_);
  init_params.create_http_post_provider_factory = base::BindRepeating(
      [](const std::string& user_agent,
         std::unique_ptr<network::PendingSharedURLLoaderFactory>
             pending_url_loader_factory)
          -> std::unique_ptr<syncer::HttpPostProviderFactory> {
        return std::make_unique<syncer::HttpBridgeFactory>(
            user_agent, std::move(pending_url_loader_factory));
      });
  init_params.url_loader_factory = sequence_local_factory_;
  connection_tracker_ = std::make_unique<network::NetworkConnectionTracker>(
      base::BindRepeating(&pmaf::PmafNetwork::BindNetworkChangeManager,
                          base::Unretained(options_.network)));
  init_params.network_connection_tracker = connection_tracker_.get();
  init_params.channel = version_info::Channel::UNKNOWN;
  init_params.debug_identifier = "pmaf-android";
  init_params.os_crypt_async = os_crypt_.get();

  sync_service_ = std::make_unique<syncer::BraveSyncServiceImpl>(
      std::move(init_params), std::make_unique<PmafSyncServiceImplDelegate>(),
      os_crypt_.get());

  // The engine factory needs the device-info tracker, which exists now; the
  // factory in turn is what SyncClient hands to the engine.
  engine_factory_ = std::make_unique<browser_sync::SyncEngineFactoryImpl>(
      sync_client, device_info_service_->GetDeviceInfoTracker(),
      options_.data_dir.Append("sync_engine"));
  // Back-fill the factory pointer inside the already-built client.
  static_cast<PmafSyncClient*>(sync_client.get())->set_engine_factory(
      engine_factory_.get());

  sync_service_->AddObserver(this);
  return true;
}

bool PmafSyncService::JoinChainOnSyncThread(const std::string& seed_words) {
  if (!sync_service_) {
    return false;
  }
  if (!initialized_) {
    // Initialize before SetSyncCode: the seed pref change synchronously
    // fires BraveSyncServiceImpl's observer -> TryStart, which requires
    // user_settings_ (created by Initialize) to exist.
    DataTypeController::TypeVector controllers;
    controllers.push_back(
        std::make_unique<password_manager::PasswordDataTypeController>(
            options_.vault->CreatePasswordSyncControllerDelegate(),
            options_.vault->CreatePasswordSyncControllerDelegate(),
            /*batch_uploader=*/nullptr));
    auto device_delegate_for_full =
        std::make_unique<syncer::ForwardingDataTypeControllerDelegate>(
            device_info_service_->GetControllerDelegate().get());
    auto device_delegate_for_transport =
        std::make_unique<syncer::ForwardingDataTypeControllerDelegate>(
            device_info_service_->GetControllerDelegate().get());
    controllers.push_back(std::make_unique<DataTypeController>(
        syncer::DEVICE_INFO, std::move(device_delegate_for_full),
        std::move(device_delegate_for_transport)));
    sync_service_->Initialize(std::move(controllers));
    initialized_ = true;
  }
  if (!sync_service_->SetSyncCode(seed_words)) {
    LOG(INFO) << "pmaf: SetSyncCode failed";
    return false;
  }
  // Brave's own Android join path (brave_sync_worker.cc) marks initial sync
  // setup complete; without it BraveSyncServiceImpl::OnEngineInitialized
  // never feeds the seed as the Nigori decryption passphrase and encrypted
  // types stay blocked forever.
  sync_service_->GetUserSettings()->SetInitialSyncFeatureSetupComplete();
  LOG(INFO) << "pmaf: chain joined, sync engine start requested";
  return true;
}

void PmafSyncService::LeaveChainOnSyncThread() {
  if (!sync_service_) {
    return;
  }
  sync_service_->StopAndClearWithResetLocalDataReason();
}

std::string PmafSyncService::StatusJsonOnSyncThread() {
  if (!sync_service_) {
    return std::string("{}");
  }
  base::DictValue dict;
  const bool engine_initialized = sync_service_->IsEngineInitialized();
  dict.Set("engine_initialized", engine_initialized);
  dict.Set("setup_in_progress", sync_service_->IsSetupInProgress());
  dict.Set("chain_joined", engine_initialized);
  dict.Set("last_cycle_ms", static_cast<int>(last_cycle_ms_ / 1000) * 1000);
  syncer::SyncTransportDataPrefs transport_prefs(pref_service_.get(),
                                                 signin::GaiaIdHash());
  dict.Set("cache_guid", transport_prefs.GetCacheGuid());
  dict.Set("selected_types", syncer::UserSelectableTypeSetToValueList(
             sync_service_->GetUserSettings()->GetSelectedTypes()));
  std::string json;
  base::JSONWriter::Write(dict, &json);
  return json;
}

bool PmafSyncService::EngineInitializedOnSyncThread() {
  return sync_service_ && sync_service_->IsEngineInitialized();
}

bool PmafSyncService::JoinChain(const std::string& seed_words) {
  bool ok = false;
  base::WaitableEvent done;
  sync_thread_.task_runner()->PostTask(
      FROM_HERE,
      base::BindOnce(
          [](PmafSyncService* self, const std::string& words, bool* out,
             base::WaitableEvent* event) {
            *out = self->JoinChainOnSyncThread(words);
            event->Signal();
          },
          base::Unretained(this), seed_words, &ok, &done));
  done.Wait();
  return ok;
}

void PmafSyncService::LeaveChain() {
  base::WaitableEvent done;
  sync_thread_.task_runner()->PostTask(
      FROM_HERE,
      base::BindOnce(
          [](PmafSyncService* self, base::WaitableEvent* event) {
            self->LeaveChainOnSyncThread();
            event->Signal();
          },
          base::Unretained(this), &done));
  done.Wait();
}

std::string PmafSyncService::status_json() {
  std::string json;
  base::WaitableEvent done;
  sync_thread_.task_runner()->PostTask(
      FROM_HERE,
      base::BindOnce(
          [](PmafSyncService* self, std::string* out,
             base::WaitableEvent* event) {
            *out = self->StatusJsonOnSyncThread();
            event->Signal();
          },
          base::Unretained(this), &json, &done));
  done.Wait();
  return json;
}

void PmafSyncService::OnStateChanged(syncer::SyncService* sync) {
  if (sync && sync->IsEngineInitialized()) {
    engine_ready_ = true;
    LOG(INFO) << "pmaf: sync engine initialized";
  }
}

void PmafSyncService::OnSyncCycleCompleted(syncer::SyncService* sync) {
  last_cycle_ms_ = base::Time::Now().InMillisecondsSinceUnixEpoch();
  std::string types;
  if (sync) {
    const auto selected = sync->GetUserSettings()->GetSelectedTypes();
    using SetT = decltype(selected);
    for (int i = 0; i <= static_cast<int>(SetT::kMaxValue); ++i) {
      auto t = static_cast<syncer::UserSelectableType>(i);
      if (selected.Has(t)) {
        types += std::string(syncer::GetUserSelectableTypeName(t)) + ",";
      }
    }
  }
  LOG(INFO) << "pmaf: sync cycle completed selected=" << types;
}

void PmafSyncService::OnSyncShutdown(syncer::SyncService* sync) {
  // The service is owned here and torn down together with this object.
}

bool PmafSyncService::engine_initialized() {
  bool ok = false;
  base::WaitableEvent done;
  sync_thread_.task_runner()->PostTask(
      FROM_HERE,
      base::BindOnce(
          [](PmafSyncService* self, bool* out, base::WaitableEvent* event) {
            *out = self->EngineInitializedOnSyncThread();
            event->Signal();
          },
          base::Unretained(this), &ok, &done));
  done.Wait();
  return ok;
}

}  // namespace pmaf
