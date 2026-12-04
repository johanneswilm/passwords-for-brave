/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

// JNI facade between the Java app layer and the C++ core.
//
// Uses *raw* JNI only (no jni_zero / base::android JNI helpers): this library
// is built with android_only_explicit_jni_exports.lst, which exports only
// JNI_OnLoad, so Java_* symbols can never be found by dynamic lookup.
// JNI_OnLoad therefore registers every native method via RegisterNatives.

#include <jni.h>

#include <android/log.h>

#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "base/command_line.h"
#include "base/logging.h"
#include "base/feature_list.h"
#include "base/files/file_path.h"
#include "base/rand_util.h"
#include "base/strings/utf_string_conversions.h"
#include "base/synchronization/waitable_event.h"
#include "base/task/task_traits.h"
#include "base/task/thread_pool.h"
#include "base/task/thread_pool/thread_pool_instance.h"
#include "brave/pmaf/core/crypto/keystore.h"
#include "brave/pmaf/core/crypto/seed_store.h"
#include "brave/pmaf/core/sync/pmaf_network.h"
#include "brave/pmaf/core/sync/pmaf_sync_service.h"
#include "brave/pmaf/core/vault/vault_service.h"
#include "components/os_crypt/async/browser/os_crypt_async.h"
#include "mojo/core/embedder/embedder.h"

namespace {

using pmaf::VaultEntry;
using pmaf::VaultService;

JavaVM* g_jvm = nullptr;
VaultService* g_vault = nullptr;             // Lives for the process lifetime.
pmaf::SeedStore* g_seed_store = nullptr;     // Lives for the process lifetime.
pmaf::PmafNetwork* g_network = nullptr;              // ditto
pmaf::PmafSyncService* g_sync = nullptr;             // ditto
bool g_mojo_started = false;
base::FilePath* g_db_path = nullptr;   // process lifetime
base::FilePath* g_seed_path = nullptr; // ditto

constexpr char kVaultBridgeClass[] =
    "app/passwordsforbrave/android/vault/VaultBridge";
constexpr char kSyncBridgeClass[] =
    "app/passwordsforbrave/android/sync/SyncBridge";
constexpr char kEntryClass[] =
    "app/passwordsforbrave/android/vault/VaultEntry";

// Cached reflection handles for the VaultEntry POJO.
struct EntryRef {
  jobject clazz = nullptr;  // global ref to java.lang.Class
  jmethodID constructor = nullptr;
  jfieldID primary_key = nullptr;
  jfieldID signon_realm = nullptr;
  jfieldID url = nullptr;
  jfieldID action = nullptr;
  jfieldID username = nullptr;
  jfieldID password = nullptr;
  jfieldID note = nullptr;
  jfieldID created_ms = nullptr;
  jfieldID modified_ms = nullptr;
  jfieldID last_used_ms = nullptr;
};

EntryRef g_entry_ref;

bool EnsureEntryRef(JNIEnv* env) {
  if (g_entry_ref.clazz) {
    return true;
  }
  jobject local = env->FindClass(kEntryClass);
  if (!local) {
    env->ExceptionClear();
    return false;
  }
  g_entry_ref.clazz = env->NewGlobalRef(local);
  env->DeleteLocalRef(local);
  if (!g_entry_ref.clazz) {
    return false;
  }
  auto clazz = static_cast<jclass>(g_entry_ref.clazz);
  g_entry_ref.constructor = env->GetMethodID(clazz, "<init>", "()V");
  g_entry_ref.primary_key = env->GetFieldID(clazz, "primaryKey", "J");
  g_entry_ref.signon_realm =
      env->GetFieldID(clazz, "signonRealm", "Ljava/lang/String;");
  g_entry_ref.url = env->GetFieldID(clazz, "url", "Ljava/lang/String;");
  g_entry_ref.action = env->GetFieldID(clazz, "action", "Ljava/lang/String;");
  g_entry_ref.username =
      env->GetFieldID(clazz, "username", "Ljava/lang/String;");
  g_entry_ref.password =
      env->GetFieldID(clazz, "password", "Ljava/lang/String;");
  g_entry_ref.note = env->GetFieldID(clazz, "note", "Ljava/lang/String;");
  g_entry_ref.created_ms = env->GetFieldID(clazz, "createdMs", "J");
  g_entry_ref.modified_ms = env->GetFieldID(clazz, "modifiedMs", "J");
  g_entry_ref.last_used_ms = env->GetFieldID(clazz, "lastUsedMs", "J");
  if (env->ExceptionCheck()) {
    env->ExceptionClear();
    return false;
  }
  return g_entry_ref.constructor && g_entry_ref.primary_key &&
         g_entry_ref.signon_realm && g_entry_ref.url && g_entry_ref.action &&
         g_entry_ref.username && g_entry_ref.password && g_entry_ref.note &&
         g_entry_ref.created_ms && g_entry_ref.modified_ms &&
         g_entry_ref.last_used_ms;
}

std::string JStringToUtf8(JNIEnv* env, jstring str) {
  if (!str) {
    return std::string();
  }
  const char* chars = env->GetStringUTFChars(str, nullptr);
  if (!chars) {
    env->ExceptionClear();
    return std::string();
  }
  std::string out(chars);
  env->ReleaseStringUTFChars(str, chars);
  return out;
}

std::u16string JStringToUtf16(JNIEnv* env, jstring str) {
  if (!str) {
    return std::u16string();
  }
  const jsize len = env->GetStringLength(str);
  std::u16string out(static_cast<size_t>(len), 0);
  if (len) {
    env->GetStringRegion(str, 0, len, reinterpret_cast<jchar*>(&out[0]));
  }
  return out;
}

jstring Utf8ToJString(JNIEnv* env, const std::string& value) {
  return env->NewStringUTF(value.c_str());
}

jstring Utf16ToJString(JNIEnv* env, const std::u16string& value) {
  return env->NewString(reinterpret_cast<const jchar*>(value.data()),
                        static_cast<jsize>(value.size()));
}

std::string GetStringFieldUtf8(JNIEnv* env, jobject obj, jfieldID field) {
  auto str = static_cast<jstring>(env->GetObjectField(obj, field));
  std::string out = JStringToUtf8(env, str);
  if (str) {
    env->DeleteLocalRef(str);
  }
  return out;
}

std::u16string GetStringFieldUtf16(JNIEnv* env, jobject obj, jfieldID field) {
  auto str = static_cast<jstring>(env->GetObjectField(obj, field));
  std::u16string out = JStringToUtf16(env, str);
  if (str) {
    env->DeleteLocalRef(str);
  }
  return out;
}

void SetStringFieldUtf8(JNIEnv* env,
                        jobject obj,
                        jfieldID field,
                        const std::string& value) {
  auto str = Utf8ToJString(env, value);
  env->SetObjectField(obj, field, str);
  if (str) {
    env->DeleteLocalRef(str);
  }
}

void SetStringFieldUtf16(JNIEnv* env,
                         jobject obj,
                         jfieldID field,
                         const std::u16string& value) {
  auto str = Utf16ToJString(env, value);
  env->SetObjectField(obj, field, str);
  if (str) {
    env->DeleteLocalRef(str);
  }
}

VaultEntry ReadEntry(JNIEnv* env, jobject obj) {
  VaultEntry entry;
  entry.primary_key = env->GetLongField(obj, g_entry_ref.primary_key);
  entry.signon_realm = GetStringFieldUtf8(env, obj, g_entry_ref.signon_realm);
  entry.url = GetStringFieldUtf8(env, obj, g_entry_ref.url);
  entry.action = GetStringFieldUtf8(env, obj, g_entry_ref.action);
  entry.username = GetStringFieldUtf16(env, obj, g_entry_ref.username);
  entry.password = GetStringFieldUtf16(env, obj, g_entry_ref.password);
  entry.note = GetStringFieldUtf16(env, obj, g_entry_ref.note);
  entry.created_ms = env->GetLongField(obj, g_entry_ref.created_ms);
  entry.modified_ms = env->GetLongField(obj, g_entry_ref.modified_ms);
  entry.last_used_ms = env->GetLongField(obj, g_entry_ref.last_used_ms);
  return entry;
}

jobject MakeEntry(JNIEnv* env, const VaultEntry& entry) {
  jobject obj = env->NewObject(static_cast<jclass>(g_entry_ref.clazz),
                               g_entry_ref.constructor);
  if (!obj) {
    env->ExceptionClear();
    return nullptr;
  }
  env->SetLongField(obj, g_entry_ref.primary_key, entry.primary_key);
  SetStringFieldUtf8(env, obj, g_entry_ref.signon_realm, entry.signon_realm);
  SetStringFieldUtf8(env, obj, g_entry_ref.url, entry.url);
  SetStringFieldUtf8(env, obj, g_entry_ref.action, entry.action);
  SetStringFieldUtf16(env, obj, g_entry_ref.username, entry.username);
  SetStringFieldUtf16(env, obj, g_entry_ref.password, entry.password);
  SetStringFieldUtf16(env, obj, g_entry_ref.note, entry.note);
  env->SetLongField(obj, g_entry_ref.created_ms, entry.created_ms);
  env->SetLongField(obj, g_entry_ref.modified_ms, entry.modified_ms);
  env->SetLongField(obj, g_entry_ref.last_used_ms, entry.last_used_ms);
  if (env->ExceptionCheck()) {
    env->ExceptionClear();
    env->DeleteLocalRef(obj);
    return nullptr;
  }
  return obj;
}

jobjectArray MakeEntryArray(JNIEnv* env,
                            const std::vector<VaultEntry>& entries,
                            bool include_passwords) {
  jobjectArray array = env->NewObjectArray(
      static_cast<jsize>(entries.size()),
      static_cast<jclass>(g_entry_ref.clazz), nullptr);
  if (!array) {
    env->ExceptionClear();
    return nullptr;
  }
  for (size_t i = 0; i < entries.size(); ++i) {
    VaultEntry copy = entries[i];
    if (!include_passwords) {
      copy.password.clear();
    }
    jobject obj = MakeEntry(env, copy);
    if (!obj) {
      env->DeleteLocalRef(array);
      return nullptr;
    }
    env->SetObjectArrayElement(array, static_cast<jsize>(i), obj);
    env->DeleteLocalRef(obj);
  }
  return array;
}

// Forward: starts network+sync threads and builds the sync stack.
bool EnsureSyncStarted();

// Vault DB operations.

jboolean NativeInit(JNIEnv* env,
                    jclass,
                    jstring db_path,
                    jstring seed_path) {
  if (g_vault) {
    return JNI_TRUE;
  }
  if (!EnsureEntryRef(env)) {
    return JNI_FALSE;
  }
  if (!pmaf::InitKeystoreBridge(g_jvm, env)) {
    return JNI_FALSE;
  }
  const base::FilePath db(JStringToUtf8(env, db_path));
  const base::FilePath seed(JStringToUtf8(env, seed_path));
  g_db_path = new base::FilePath(db);
  g_seed_path = new base::FilePath(seed);

  // The sync service owns the Keystore-backed OSCryptAsync, created on the
  // sync sequence (BraveSyncServiceImpl::GetInstance requires that), and the
  // vault consumes the resulting Encryptor from it.
  if (!EnsureSyncStarted()) {
    return JNI_FALSE;
  }
  scoped_refptr<os_crypt_async::Encryptor> encryptor;
  base::WaitableEvent encryptor_ready;
  g_sync->sync_task_runner()->PostTask(
      FROM_HERE,
      base::BindOnce(
          [](scoped_refptr<os_crypt_async::Encryptor>* out,
             base::WaitableEvent* event,
             os_crypt_async::OSCryptAsync* os_crypt) {
            os_crypt->GetInstance(base::BindOnce(
                [](scoped_refptr<os_crypt_async::Encryptor>* out2,
                   base::WaitableEvent* event2,
                   scoped_refptr<os_crypt_async::Encryptor> instance) {
                  *out2 = std::move(instance);
                  event2->Signal();
                },
                out, event));
          },
          &encryptor, &encryptor_ready, g_sync->os_crypt()));
  encryptor_ready.Wait();
  if (!encryptor) {
    return JNI_FALSE;
  }

  auto service = VaultService::Create(db, std::move(encryptor));
  if (!service) {
    return JNI_FALSE;
  }
  g_vault = service.release();
  if (g_sync) {
    g_sync->SetVault(g_vault);
  }
  g_seed_store = new pmaf::SeedStore(seed);
  return JNI_TRUE;
}

jboolean NativeAdd(JNIEnv* env, jclass, jobject entry) {
  if (!g_vault) {
    return JNI_FALSE;
  }
  VaultEntry e = ReadEntry(env, entry);
  if (!g_vault->AddEntry(e)) {
    return JNI_FALSE;
  }
  env->SetLongField(entry, g_entry_ref.primary_key, e.primary_key);
  return JNI_TRUE;
}

jboolean NativeUpdate(JNIEnv* env, jclass, jobject entry) {
  return g_vault && g_vault->UpdateEntry(ReadEntry(env, entry)) ? JNI_TRUE
                                                                : JNI_FALSE;
}

jboolean NativeRemove(JNIEnv*, jclass, jlong primary_key) {
  return g_vault && g_vault->RemoveEntry(primary_key) ? JNI_TRUE : JNI_FALSE;
}

jobjectArray NativeList(JNIEnv* env, jclass, jboolean include_passwords) {
  if (!g_vault) {
    return nullptr;
  }
  return MakeEntryArray(env, g_vault->ListEntries(), include_passwords);
}

jobjectArray NativeQueryByOrigin(JNIEnv* env,
                                 jclass,
                                 jstring host,
                                 jboolean include_passwords) {
  if (!g_vault) {
    return nullptr;
  }
  return MakeEntryArray(env, g_vault->QueryByOrigin(JStringToUtf8(env, host)),
                        include_passwords);
}

jobjectArray NativeSearch(JNIEnv* env,
                          jclass,
                          jstring needle,
                          jboolean include_passwords) {
  if (!g_vault) {
    return nullptr;
  }
  return MakeEntryArray(env, g_vault->Search(JStringToUtf16(env, needle)),
                        include_passwords);
}

void NativeTouch(JNIEnv*, jclass, jlong primary_key) {
  if (g_vault) {
    g_vault->TouchEntry(primary_key);
  }
}

jboolean NativeResetVault(JNIEnv*, jclass) {
  return g_vault && g_vault->ResetAndRecreate() ? JNI_TRUE : JNI_FALSE;
}

// Seed custody (Phase 2 pairing): Keystore-wrapped at rest.

jboolean NativeSaveSeed(JNIEnv* env, jclass, jstring seed_words) {
  if (!g_seed_store) {
    return JNI_FALSE;
  }
  return g_seed_store->Save(JStringToUtf8(env, seed_words)).has_value()
             ? JNI_TRUE
             : JNI_FALSE;
}

jstring NativeLoadSeed(JNIEnv* env, jclass) {
  if (!g_seed_store) {
    return nullptr;
  }
  auto seed = g_seed_store->Load();
  if (!seed.has_value()) {
    return nullptr;
  }
  return Utf8ToJString(env, *seed);
}

jboolean NativeHasSeed(JNIEnv*, jclass) {
  return g_seed_store && g_seed_store->HasSeed() ? JNI_TRUE : JNI_FALSE;
}

jboolean NativeClearSeed(JNIEnv*, jclass) {
  if (!g_seed_store) {
    return JNI_FALSE;
  }
  if (g_sync) {
    g_sync->LeaveChain();
  }
  return g_seed_store->Clear().has_value() ? JNI_TRUE : JNI_FALSE;
}

// Sync engine (Phase 2). All of these block the *JNI caller* until the sync
// sequence has completed the operation; the Java layer must invoke them off
// the UI thread.

bool EnsureSyncStarted() {
  if (!g_db_path || !g_seed_path) {
    return false;
  }
  if (!g_network) {
    g_network = new pmaf::PmafNetwork();
    if (!g_network->started()) {
      return false;
    }
  }
  if (!g_sync) {
    pmaf::PmafSyncService::Options options;
    options.data_dir = g_db_path->DirName().Append("sync");
    options.vault_path = *g_db_path;
    options.vault = g_vault;  // may still be null; attached via SetVault()
    options.network = g_network;
    options.os_key_path = g_seed_path->ReplaceExtension(
        FILE_PATH_LITERAL("oskey"));
    options.device_name = "Passwords for Brave";
    g_sync = pmaf::PmafSyncService::Create(options).release();
  }
  return g_sync != nullptr;
}

jboolean NativeJoinChain(JNIEnv* env, jclass, jstring seed_words) {
  if (!EnsureSyncStarted()) {
    return JNI_FALSE;
  }
  return g_sync->JoinChain(JStringToUtf8(env, seed_words)) ? JNI_TRUE
                                                           : JNI_FALSE;
}

jboolean NativeLeaveChain(JNIEnv*, jclass) {
  if (!g_sync) {
    return JNI_FALSE;
  }
  g_sync->LeaveChain();
  return JNI_TRUE;
}

jboolean NativeSyncJoined(JNIEnv*, jclass) {
  return g_sync && g_sync->engine_initialized() ? JNI_TRUE : JNI_FALSE;
}

jstring NativeSyncStatus(JNIEnv* env, jclass) {
  if (!g_sync) {
    return nullptr;
  }
  return Utf8ToJString(env, g_sync->status_json());
}

const JNINativeMethod kVaultMethods[] = {
    {"nativeInit", "(Ljava/lang/String;Ljava/lang/String;)Z",
     reinterpret_cast<void*>(&NativeInit)},
    {"nativeAdd", "(Lapp/passwordsforbrave/android/vault/VaultEntry;)Z",
     reinterpret_cast<void*>(&NativeAdd)},
    {"nativeUpdate", "(Lapp/passwordsforbrave/android/vault/VaultEntry;)Z",
     reinterpret_cast<void*>(&NativeUpdate)},
    {"nativeRemove", "(J)Z", reinterpret_cast<void*>(&NativeRemove)},
    {"nativeList", "(Z)[Lapp/passwordsforbrave/android/vault/VaultEntry;",
     reinterpret_cast<void*>(&NativeList)},
    {"nativeQueryByOrigin",
     "(Ljava/lang/String;Z)[Lapp/passwordsforbrave/android/vault/VaultEntry;",
     reinterpret_cast<void*>(&NativeQueryByOrigin)},
    {"nativeSearch",
     "(Ljava/lang/String;Z)[Lapp/passwordsforbrave/android/vault/VaultEntry;",
     reinterpret_cast<void*>(&NativeSearch)},
    {"nativeTouch", "(J)V", reinterpret_cast<void*>(&NativeTouch)},
    {"nativeResetVault", "()Z", reinterpret_cast<void*>(&NativeResetVault)},
};

const JNINativeMethod kSeedMethods[] = {
    {"nativeSaveSeed", "(Ljava/lang/String;)Z",
     reinterpret_cast<void*>(&NativeSaveSeed)},
    {"nativeLoadSeed", "()Ljava/lang/String;",
     reinterpret_cast<void*>(&NativeLoadSeed)},
    {"nativeHasSeed", "()Z", reinterpret_cast<void*>(&NativeHasSeed)},
    {"nativeClearSeed", "()Z", reinterpret_cast<void*>(&NativeClearSeed)},
    {"nativeJoinChain", "(Ljava/lang/String;)Z",
     reinterpret_cast<void*>(&NativeJoinChain)},
    {"nativeLeaveChain", "()Z", reinterpret_cast<void*>(&NativeLeaveChain)},
    {"nativeSyncJoined", "()Z",
     reinterpret_cast<void*>(&NativeSyncJoined)},
    {"nativeSyncStatus", "()Ljava/lang/String;",
     reinterpret_cast<void*>(&NativeSyncStatus)},
};

bool RegisterFor(JNIEnv* env,
                 const char* class_name,
                 const JNINativeMethod* methods,
                 size_t count) {
  jclass clazz = env->FindClass(class_name);
  if (!clazz) {
    env->ExceptionClear();
    return false;
  }
  const bool ok =
      env->RegisterNatives(clazz, methods, static_cast<jint>(count)) == JNI_OK;
  if (!ok) {
    env->ExceptionClear();
  }
  env->DeleteLocalRef(clazz);
  return ok;
}

}  // namespace

// Route Chromium LOG()/VLOG() output into Android's logcat so the sync
// lifecycle is observable from `adb logcat`.
bool PmafLogcatHandler(int severity, const char* /*file*/, int /*line*/,
                       size_t /*message_start*/,
                       const std::string& message) {
  int prio = ANDROID_LOG_DEBUG;
  switch (severity) {
    case logging::LOGGING_VERBOSE:
    case logging::LOGGING_INFO:
      prio = ANDROID_LOG_INFO;
      break;
    case logging::LOGGING_WARNING:
      prio = ANDROID_LOG_WARN;
      break;
    case logging::LOGGING_ERROR:
    case logging::LOGGING_FATAL:
      prio = ANDROID_LOG_ERROR;
      break;
    default:
      break;
  }
  __android_log_print(prio, "pmaf", "%s", message.c_str());
  return true;
}

// This .so is loaded directly by the app (System.loadLibrary), so it owns its
// JNI_OnLoad: it records the JavaVM, registers all natives explicitly, and
// starts the Chromium thread pool the vault sequence runs on.
extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
  JNIEnv* env = nullptr;
  if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK) {
    return JNI_ERR;
  }
  g_jvm = vm;
  // Standalone embedder: base::CommandLine and no content module, so mojo core must be initialized
  // before any mojo binding (network service, cert verifier) is used.
  if (!g_mojo_started) {
    if (!base::CommandLine::InitializedForCurrentProcess()) {
      base::CommandLine::Init(0, nullptr);
      base::CommandLine::ForCurrentProcess()->AppendSwitchASCII(
          "vmodule",
          "pmaf_sync_service=1,pmaf_network=1,brave_sync_service_impl=1,"
          "brave_sync_auth_manager=1,sync_service_impl=1,sync_auth_manager=1,"
          "auth_manager=1,nigori=1,data_type_worker=1,configure=1,"
          "sync_scheduler_impl=1,syncer_service_connection=1,"
          "get_updates_processor=1");
    }
    logging::SetLogMessageHandler(&PmafLogcatHandler);
    // Standalone embedder: initialize FeatureList from strings (no Java
    // initializer). LevelDBCacheSize must be enabled because
    // leveldb_env::Options otherwise probes the Java low-memory threshold
    // (org.chromium.base.SysUtils), which is unavailable here and aborts
    // with JNI_ZERO_CHECK(g_jvm) when sync opens its LevelDB stores.
    base::FeatureList::InitInstance("LevelDBCacheSize",
                                    "SyncRecordDeviceStatisticsMetrics");
    mojo::core::Init();
    g_mojo_started = true;
  }
  RegisterFor(env, kVaultBridgeClass, kVaultMethods,
              sizeof(kVaultMethods) / sizeof(kVaultMethods[0]));
  RegisterFor(env, kSyncBridgeClass, kSeedMethods,
              sizeof(kSeedMethods) / sizeof(kSeedMethods[0]));
  if (!base::ThreadPoolInstance::Get()) {
    base::ThreadPoolInstance::CreateAndStartWithDefaultParams("PmafThreadPool");
  }
  return JNI_VERSION_1_6;
}
