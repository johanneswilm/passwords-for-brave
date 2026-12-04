/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

#include "brave/pmaf/core/sync/pmaf_network.h"

#include <utility>

#include "base/functional/bind.h"
#include "base/synchronization/waitable_event.h"
#include "mojo/public/cpp/bindings/pending_receiver.h"
#include "mojo/public/cpp/bindings/pending_remote.h"
#include "mojo/public/cpp/bindings/remote.h"
#include "net/base/net_errors.h"
#include "net/http/http_request_headers.h"
#include "net/traffic_annotation/network_traffic_annotation.h"
#include "services/cert_verifier/cert_verifier_service_factory.h"
#include "services/cert_verifier/public/mojom/cert_verifier_service_factory.mojom.h"
#include "services/network/network_service.h"
#include "services/network/public/cpp/originating_process_id.h"
#include "services/network/public/cpp/resource_request.h"
#include "services/network/public/cpp/shared_url_loader_factory.h"
#include "services/network/public/cpp/simple_url_loader.h"
#include "services/network/public/cpp/wrapper_shared_url_loader_factory.h"
#include "services/network/public/mojom/network_change_manager.mojom.h"
#include "services/network/public/mojom/url_loader_factory.mojom.h"
#include "services/network/public/mojom/url_response_head.mojom.h"

namespace pmaf {

// Relays each mojom::URLLoaderFactory::Clone() to the NetworkContext's root
// factory on the network sequence, so clients on other sequences get
// endpoints bound on their own sequence.
class PmafNetwork::URLLoaderFactoryForwarder
    : public network::mojom::URLLoaderFactory {
 public:
  explicit URLLoaderFactoryForwarder(network::mojom::URLLoaderFactory* real)
      : real_(real) {}
  URLLoaderFactoryForwarder(const URLLoaderFactoryForwarder&) = delete;
  URLLoaderFactoryForwarder& operator=(const URLLoaderFactoryForwarder&) =
      delete;
  ~URLLoaderFactoryForwarder() override = default;

  // network::mojom::URLLoaderFactory:
  void CreateLoaderAndStart(
      mojo::PendingReceiver<network::mojom::URLLoader> loader,
      int32_t request_id,
      uint32_t options,
      const network::ResourceRequest& request,
      mojo::PendingRemote<network::mojom::URLLoaderClient> client,
      const net::MutableNetworkTrafficAnnotationTag& traffic_annotation)
      override {
    real_->CreateLoaderAndStart(std::move(loader), request_id, options,
                                request, std::move(client),
                                traffic_annotation);
  }
  void Clone(mojo::PendingReceiver<network::mojom::URLLoaderFactory> receiver)
      override {
    real_->Clone(std::move(receiver));
  }

 private:
  raw_ptr<network::mojom::URLLoaderFactory> real_;
};


namespace {

// Required by network service mojom validation; requests are cookie-less
// fetches driven by our own code.
constexpr int32_t kMaxBodySize = 1 << 20;

net::NetworkTrafficAnnotationTag TrafficAnnotation() {
  return net::DefineNetworkTrafficAnnotation("pmaf_request", R"(
        semantics {
          sender: "Passwords for Brave"
          description:
            "Fetches app-to-site association metadata (assetlinks.json) and "
            "talks to the end-to-end-encrypted Brave Sync relay."
          trigger:
            "An app requests autofill for a saved origin, or the sync "
            "engine runs a cycle."
          data: "Sync payloads are end-to-end encrypted; assetlinks "
                "requests send no user data."
          destination: WEBSITE
        }
        policy {
          cookies_allowed: NO
          setting: "The feature cannot be disabled in settings; the app is "
                   "not a browser."
          policy_exception_justification: "Not implemented."
        })");
}

}  // namespace

PmafNetwork::PmafNetwork() : network_thread_("PmafNetwork") {
  if (!network_thread_.StartWithOptions(
          base::Thread::Options(base::MessagePumpType::IO, 0))) {
    return;
  }
  user_agent_ = "PasswordsForBrave/0.1 (Android)";

  // This constructor may run on a bare (non-sequenced) thread; every mojo
  // endpoint must be created, used and destroyed on the network sequence.
  bool ready = false;
  base::WaitableEvent started_event;
  network_thread_.task_runner()->PostTask(
      FROM_HERE, base::BindOnce(&PmafNetwork::StartOnNetworkThread,
                                base::Unretained(this), &ready,
                                &started_event));
  started_event.Wait();
  if (!ready) {
    return;
  }

  started_ = true;
}

void PmafNetwork::StartOnNetworkThread(
    bool* ok,
    base::WaitableEvent* done) {
  // Cert verifier service factory (in-process, on this sequence).
  cert_verifier_factory_ =
      std::make_unique<cert_verifier::CertVerifierServiceFactoryImpl>(
          cert_verifier_remote_.BindNewPipeAndPassReceiver());

  // Network service (per-process singleton), on this sequence.
  network_service_ = network::NetworkService::Create(
      network_service_remote_.BindNewPipeAndPassReceiver());
  if (!network_service_) {
    *ok = false;
    done->Signal();
    return;
  }

  // Network context with the cert verifier attached; no cookies, no storage.
  mojo::PendingRemote<cert_verifier::mojom::CertVerifierService> cert_remote;
  mojo::PendingRemote<cert_verifier::mojom::CertVerifierServiceClient>
      cert_client_remote;
  mojo::PendingReceiver<cert_verifier::mojom::CertVerifierServiceClient>
      cert_client_receiver =
          cert_client_remote.InitWithNewPipeAndPassReceiver();
  cert_verifier_remote_->GetNewCertVerifier(
      cert_remote.InitWithNewPipeAndPassReceiver(),
      /*updater=*/mojo::NullReceiver(), std::move(cert_client_remote),
      cert_verifier::mojom::CertVerifierCreationParams::New());

  auto params = network::mojom::NetworkContextParams::New();
  auto cert_params = network::mojom::CertVerifierServiceRemoteParams::New();
  cert_params->cert_verifier_service = std::move(cert_remote);
  cert_params->cert_verifier_service_client_receiver =
      std::move(cert_client_receiver);
  params->cert_verifier_params = std::move(cert_params);
  network_service_remote_->CreateNetworkContext(
      network_context_.BindNewPipeAndPassReceiver(), std::move(params));

  // One thread-safe shared factory for all sequences (sync, vault, main);
  // each sequence lazily binds its own URLLoaderFactory instance.
  auto factory_params = network::mojom::URLLoaderFactoryParams::New();
  factory_params->process_id = network::OriginatingProcessId::browser();
  factory_params->is_orb_enabled = false;
  factory_params->is_trusted = true;
  mojo::PendingRemote<network::mojom::URLLoaderFactory> factory_remote;
  network_context_->CreateURLLoaderFactory(
      factory_remote.InitWithNewPipeAndPassReceiver(),
      std::move(factory_params));
  shared_url_loader_factory_ = network::SharedURLLoaderFactory::Create(
      std::make_unique<network::WrapperPendingSharedURLLoaderFactory>(
          std::move(factory_remote)));
  // Root clone used by per-sequence forwarders (see
  // CreateSequenceLocalSharedURLLoaderFactory).
  auto root_factory_params = network::mojom::URLLoaderFactoryParams::New();
  root_factory_params->process_id = network::OriginatingProcessId::browser();
  root_factory_params->is_orb_enabled = false;
  root_factory_params->is_trusted = true;
  network_context_->CreateURLLoaderFactory(
      root_factory_remote_.BindNewPipeAndPassReceiver(),
      std::move(root_factory_params));

  *ok = true;
  done->Signal();
}


scoped_refptr<network::SharedURLLoaderFactory>
PmafNetwork::CreateSequenceLocalSharedURLLoaderFactory() {
  mojo::Remote<network::mojom::URLLoaderFactory> remote;
  network_thread_.task_runner()->PostTask(
      FROM_HERE,
      base::BindOnce(
          [](PmafNetwork* self,
             mojo::PendingReceiver<network::mojom::URLLoaderFactory> receiver) {
            self->forwarder_impls_.push_back(
                std::make_unique<URLLoaderFactoryForwarder>(
                    self->root_factory_remote_.get()));
            self->factory_forwarders_.Add(self->forwarder_impls_.back().get(),
                                          std::move(receiver));
          },
          base::Unretained(this), remote.BindNewPipeAndPassReceiver()));
  return network::SharedURLLoaderFactory::Create(
      std::make_unique<network::WrapperPendingSharedURLLoaderFactory>(
          remote.Unbind()));
}

void PmafNetwork::BindNetworkChangeManager(
    mojo::PendingReceiver<network::mojom::NetworkChangeManager> receiver) {
  network_thread_.task_runner()->PostTask(
      FROM_HERE,
      base::BindOnce(
          [](network::mojom::NetworkService* service,
             mojo::PendingReceiver<network::mojom::NetworkChangeManager>
                 receiver) {
            service->GetNetworkChangeManager(std::move(receiver));
          },
          base::Unretained(network_service_.get()), std::move(receiver)));
}

PmafNetwork::~PmafNetwork() {
  if (!started_) {
    return;
  }
  // All endpoints and implementations are bound to the network sequence.
  base::WaitableEvent done;
  network_thread_.task_runner()->PostTask(
      FROM_HERE,
      base::BindOnce(
          [](PmafNetwork* self, base::WaitableEvent* event) {
            self->factory_forwarders_.Clear();
            self->root_factory_remote_.reset();
            self->shared_url_loader_factory_.reset();
            self->network_context_.reset();
            self->network_service_remote_.reset();
            self->cert_verifier_remote_.reset();
            self->network_service_.reset();
            self->cert_verifier_factory_.reset();
            event->Signal();
          },
          base::Unretained(this), base::Unretained(&done)));
  done.Wait();
}

PmafNetwork::PostResult PmafNetwork::Post(const GURL& url,
                                          const std::string& content_type,
                                          const std::string& body) {
  return RunRequest(url, "POST", content_type, body);
}

PmafNetwork::PostResult PmafNetwork::Get(const GURL& url) {
  return RunRequest(url, "GET", std::string(), std::string());
}

PmafNetwork::PostResult PmafNetwork::RunRequest(const GURL& url,
                                                const std::string& method,
                                                const std::string& content_type,
                                                const std::string& body) {
  PostResult result;
  result.net_error = net::ERR_FAILED;
  if (!started_) {
    return result;
  }

  // Requests run on the network sequence: the calling thread is blocked on
  // |done| and cannot pump the mojo messages a request needs.
  base::WaitableEvent done;
  network_thread_.task_runner()->PostTask(
      FROM_HERE,
      base::BindOnce(
          [](scoped_refptr<network::SharedURLLoaderFactory> shared_factory,
             const GURL& url, std::string method, std::string content_type,
             std::string body, std::string user_agent, PostResult* out,
             base::WaitableEvent* event) {
            auto request = std::make_unique<network::ResourceRequest>();
            request->url = url;
            request->method = method;
            request->credentials_mode = network::mojom::CredentialsMode::kOmit;
            request->headers.SetHeader(net::HttpRequestHeaders::kUserAgent,
                                       user_agent);
            auto loader = network::SimpleURLLoader::Create(std::move(request),
                                                           TrafficAnnotation());
            if (!content_type.empty()) {
              loader->AttachStringForUpload(body, content_type);
            }
            // Keep the loader and its factory pipe alive until the completion
            // callback runs.
            std::unique_ptr<network::SimpleURLLoader> keep_alive =
                std::move(loader);
            mojo::PendingRemote<network::mojom::URLLoaderFactory> pending;
            shared_factory->Clone(pending.InitWithNewPipeAndPassReceiver());
            mojo::Remote<network::mojom::URLLoaderFactory> factory_remote(
                std::move(pending));
            network::SimpleURLLoader* url_loader = keep_alive.get();
            url_loader->DownloadToString(
                factory_remote.get(),
                base::BindOnce(
                    [](std::unique_ptr<network::SimpleURLLoader> loader,
                       mojo::Remote<network::mojom::URLLoaderFactory>
                           factory_remote,
                       PostResult* out, base::WaitableEvent* event,
                       std::optional<std::string> body) {
                      out->net_error = loader->NetError();
                      if (loader->ResponseInfo() &&
                          loader->ResponseInfo()->headers) {
                        out->http_status_code =
                            loader->ResponseInfo()->headers->response_code();
                      }
                      if (body.has_value()) {
                        out->body = std::move(*body);
                      }
                      event->Signal();
                    },
                    std::move(keep_alive), std::move(factory_remote), out,
                    event),
                kMaxBodySize);
          },
          shared_url_loader_factory_, url, method, content_type, body,
          user_agent_, base::Unretained(&result), base::Unretained(&done)));
  done.Wait();
  return result;
}

}  // namespace pmaf
