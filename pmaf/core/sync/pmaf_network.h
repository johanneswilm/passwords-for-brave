/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

#ifndef PMAF_CORE_SYNC_PMAF_NETWORK_H_
#define PMAF_CORE_SYNC_PMAF_NETWORK_H_

#include <memory>
#include <optional>
#include <string>

#include "base/memory/scoped_refptr.h"
#include "base/synchronization/waitable_event.h"
#include "base/threading/thread.h"
#include "mojo/public/cpp/bindings/receiver_set.h"
#include "mojo/public/cpp/bindings/remote.h"
#include "services/network/public/cpp/network_connection_tracker.h"
#include "services/cert_verifier/public/mojom/cert_verifier_service_factory.mojom.h"
#include "services/network/public/cpp/shared_url_loader_factory.h"
#include "services/network/public/mojom/network_context.mojom.h"
#include "services/network/public/mojom/network_service.mojom.h"
#include "url/gurl.h"

namespace cert_verifier {
namespace mojom {
class CertVerifierServiceFactory;
}  // namespace mojom
class CertVerifierServiceFactoryImpl;
}  // namespace cert_verifier

namespace network {
class NetworkService;
}  // namespace network

namespace pmaf {

// In-process network stack for the standalone app (no content module):
// a dedicated thread hosting network::NetworkService, a single NetworkContext
// with the in-process cert verifier, and a SharedURLLoaderFactory handed to
// the sync engine. Also serves the app's assetlinks.json fetches.
class PmafNetwork {
 public:
  struct PostResult {
    int http_status_code = 0;
    int net_error = 0;  // 0 == net::OK
    std::string body;
  };

  PmafNetwork();
  ~PmafNetwork();

  PmafNetwork(const PmafNetwork&) = delete;
  PmafNetwork& operator=(const PmafNetwork&) = delete;

  bool started() const { return started_; }

  // Handle for SyncServiceImpl::InitParams (owned here; must not outlive).
  scoped_refptr<network::SharedURLLoaderFactory> shared_url_loader_factory()
      const {
    return shared_url_loader_factory_;
  }

  // Returns a SharedURLLoaderFactory whose mojo endpoints bind on the
  // *calling* sequence; each Clone() is relayed to the NetworkContext's
  // factory on the network sequence. Use this (not
  // shared_url_loader_factory()) from any sequence other than the network
  // one: the plain wrapper's remote is bound on the network sequence and
  // sending from elsewhere trips mojo's sequence DCHECK.
  scoped_refptr<network::SharedURLLoaderFactory>
  CreateSequenceLocalSharedURLLoaderFactory();

  // Binds `receiver` to the NetworkChangeManager served by this NetworkService.
  // Safe from any sequence (hops to the network sequence); used as the
  // NetworkConnectionTracker BindingCallback.
  void BindNetworkChangeManager(
      mojo::PendingReceiver<network::mojom::NetworkChangeManager> receiver);

  // Synchronous POST (blocks the calling thread, never the network sequence).
  // Used by the assetlinks verifier. |content_type| may be empty.
  PostResult Post(const GURL& url,
                  const std::string& content_type,
                  const std::string& body);

  // Synchronous GET, same threading contract.
  PostResult Get(const GURL& url);

  std::string user_agent() const { return user_agent_; }

 private:
  PostResult RunRequest(const GURL& url,
                        const std::string& method,
                        const std::string& content_type,
                        const std::string& body);

  // Builds the NetworkService/NetworkContext stack on the network sequence
  // (mojo endpoints must be bound there, not on the constructing thread).
  void StartOnNetworkThread(bool* ok, base::WaitableEvent* done);

  base::Thread network_thread_;
  std::unique_ptr<network::NetworkService> network_service_;
  std::unique_ptr<cert_verifier::CertVerifierServiceFactoryImpl>
      cert_verifier_factory_;
  mojo::Remote<cert_verifier::mojom::CertVerifierServiceFactory>
      cert_verifier_remote_;
  mojo::Remote<network::mojom::NetworkService> network_service_remote_;
  mojo::Remote<network::mojom::NetworkContext> network_context_;
  scoped_refptr<network::SharedURLLoaderFactory> shared_url_loader_factory_;
  // Root factory clone plus per-sequence forwarders, bound on the network
  // sequence.
  mojo::Remote<network::mojom::URLLoaderFactory> root_factory_remote_;
  mojo::ReceiverSet<network::mojom::URLLoaderFactory> factory_forwarders_;
  class URLLoaderFactoryForwarder;  // defined in .cc
  std::vector<std::unique_ptr<URLLoaderFactoryForwarder>> forwarder_impls_;
  std::string user_agent_;
  bool started_ = false;
};

}  // namespace pmaf

#endif  // PMAF_CORE_SYNC_PMAF_NETWORK_H_
