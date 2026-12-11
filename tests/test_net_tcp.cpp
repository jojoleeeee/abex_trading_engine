#include <gtest/gtest.h>

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "common/time/clock.h"
#include "net/net_runtime.h"
#include "net/poller.h"
#include "net/reactor.h"
#include "net/tcp_client.h"
#include "net/tcp_server.h"
#include "net/tls.h"
#include "net/url.h"

namespace {

using namespace std::chrono_literals;

struct GeneratedCert {
  std::string cert_pem;
  std::string key_pem;
};

GeneratedCert generate_self_signed_localhost_cert() {
  struct EvpPkeyDeleter {
    void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); }
  };
  struct X509Deleter {
    void operator()(X509* x) const { X509_free(x); }
  };
  struct X509ExtDeleter {
    void operator()(X509_EXTENSION* e) const { X509_EXTENSION_free(e); }
  };
  struct BioDeleter {
    void operator()(BIO* b) const { BIO_free(b); }
  };

  std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> pkey(EVP_EC_gen("P-256"));
  if (!pkey) {
    throw std::runtime_error("EVP_EC_gen failed");
  }

  std::unique_ptr<X509, X509Deleter> x509(X509_new());
  if (!x509) {
    throw std::runtime_error("X509_new failed");
  }

  X509_set_version(x509.get(), 2);
  ASN1_INTEGER_set(X509_get_serialNumber(x509.get()), 1);
  X509_gmtime_adj(X509_getm_notBefore(x509.get()), -60);
  X509_gmtime_adj(X509_getm_notAfter(x509.get()), 3600);
  X509_set_pubkey(x509.get(), pkey.get());

  X509_NAME* name = X509_get_subject_name(x509.get());
  X509_NAME_add_entry_by_txt(
      name, "CN", MBSTRING_ASC,
      reinterpret_cast<const unsigned char*>("localhost"), -1, -1, 0);
  X509_set_issuer_name(x509.get(), name);

  auto add_ext = [&](int nid, const char* value) {
    X509V3_CTX ctx{};
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, x509.get(), x509.get(), nullptr, nullptr, 0);
    std::unique_ptr<X509_EXTENSION, X509ExtDeleter> ext(
        X509V3_EXT_conf_nid(nullptr, &ctx, nid, value));
    if (!ext || X509_add_ext(x509.get(), ext.get(), -1) != 1) {
      throw std::runtime_error("X509_add_ext failed");
    }
  };

  add_ext(NID_basic_constraints, "critical,CA:TRUE");
  add_ext(NID_key_usage,
          "critical,digitalSignature,keyEncipherment,keyCertSign");
  add_ext(NID_subject_alt_name, "DNS:localhost,IP:127.0.0.1");

  if (X509_sign(x509.get(), pkey.get(), EVP_sha256()) <= 0) {
    throw std::runtime_error("X509_sign failed");
  }

  auto bio_to_string = [](BIO* bio) {
    BUF_MEM* bptr = nullptr;
    BIO_get_mem_ptr(bio, &bptr);
    return std::string(bptr->data, bptr->length);
  };

  std::unique_ptr<BIO, BioDeleter> cert_bio(BIO_new(BIO_s_mem()));
  PEM_write_bio_X509(cert_bio.get(), x509.get());

  std::unique_ptr<BIO, BioDeleter> key_bio(BIO_new(BIO_s_mem()));
  PEM_write_bio_PrivateKey(key_bio.get(), pkey.get(), nullptr, nullptr, 0,
                           nullptr, nullptr);

  return GeneratedCert{
      .cert_pem = bio_to_string(cert_bio.get()),
      .key_pem = bio_to_string(key_bio.get()),
  };
}

template <typename Pred>
bool wait_until(Pred&& pred, std::chrono::milliseconds timeout = 3000ms) {
  const auto deadline = std::chrono::steady_clock::now() + timeout;
  while (std::chrono::steady_clock::now() < deadline) {
    if (pred()) {
      return true;
    }
    std::this_thread::sleep_for(5ms);
  }
  return pred();
}

// =============================================================================
// URL Parser Tests
// =============================================================================

TEST(UrlTest, ParsesHttpsAndWssDefaults) {
  const auto deribit = abex::net::parse_url("https://test.deribit.com");
  ASSERT_TRUE(deribit.has_value());
  EXPECT_EQ(deribit->scheme, "https");
  EXPECT_EQ(deribit->host, "test.deribit.com");
  EXPECT_EQ(deribit->port, 443);
  EXPECT_EQ(deribit->target, "/");
  EXPECT_TRUE(deribit->is_tls());
  EXPECT_FALSE(deribit->is_websocket());

  const auto binance =
      abex::net::parse_url("wss://demo-ws-api.binance.com/ws-api/v3?foo=bar");
  ASSERT_TRUE(binance.has_value());
  EXPECT_EQ(binance->scheme, "wss");
  EXPECT_EQ(binance->host, "demo-ws-api.binance.com");
  EXPECT_EQ(binance->port, 443);
  EXPECT_EQ(binance->target, "/ws-api/v3?foo=bar");
  EXPECT_TRUE(binance->is_tls());
  EXPECT_TRUE(binance->is_websocket());
}

TEST(UrlTest, ParsesPlaintextAndExplicitPortsAndIpv4Ipv6) {
  const auto v4 = abex::net::parse_url("http://127.0.0.1:8080/health");
  ASSERT_TRUE(v4.has_value());
  EXPECT_EQ(v4->scheme, "http");
  EXPECT_EQ(v4->host, "127.0.0.1");
  EXPECT_EQ(v4->port, 8080);
  EXPECT_EQ(v4->target, "/health");
  EXPECT_FALSE(v4->is_tls());
  EXPECT_FALSE(v4->is_websocket());

  const auto ws_default = abex::net::parse_url("WS://10.0.0.5?snap=true#frag");
  ASSERT_TRUE(ws_default.has_value());
  EXPECT_EQ(ws_default->scheme, "ws");
  EXPECT_EQ(ws_default->host, "10.0.0.5");
  EXPECT_EQ(ws_default->port, 80);
  EXPECT_EQ(ws_default->target, "/?snap=true");
  EXPECT_FALSE(ws_default->is_tls());
  EXPECT_TRUE(ws_default->is_websocket());

  const auto v6 = abex::net::parse_url("wss://[::1]:8443");
  ASSERT_TRUE(v6.has_value());
  EXPECT_EQ(v6->scheme, "wss");
  EXPECT_EQ(v6->host, "::1");
  EXPECT_EQ(v6->port, 8443);
  EXPECT_EQ(v6->target, "/");
  EXPECT_TRUE(v6->is_tls());

  const auto v6_default =
      abex::net::parse_url("https://[2001:db8::1]/api/v2/public?x=1#ignored");
  ASSERT_TRUE(v6_default.has_value());
  EXPECT_EQ(v6_default->host, "2001:db8::1");
  EXPECT_EQ(v6_default->port, 443);
  EXPECT_EQ(v6_default->target, "/api/v2/public?x=1");
}

TEST(UrlTest, RejectsInvalidUrls) {
  EXPECT_FALSE(abex::net::parse_url("").has_value());
  EXPECT_FALSE(abex::net::parse_url("not-a-url").has_value());
  EXPECT_FALSE(abex::net::parse_url("://example.com").has_value());
  EXPECT_FALSE(abex::net::parse_url("ftp://example.com").has_value());
  EXPECT_FALSE(abex::net::parse_url("https://").has_value());
  EXPECT_FALSE(abex::net::parse_url("https:///path").has_value());
  EXPECT_FALSE(abex::net::parse_url("https://example.com:0").has_value());
  EXPECT_FALSE(abex::net::parse_url("https://example.com:65536").has_value());
  EXPECT_FALSE(abex::net::parse_url("https://example.com:abc").has_value());
  EXPECT_FALSE(abex::net::parse_url("https://example.com:").has_value());
  EXPECT_FALSE(abex::net::parse_url("https://[::1").has_value());
  EXPECT_FALSE(abex::net::parse_url("https://[]").has_value());
  EXPECT_FALSE(abex::net::parse_url("https://[::1]extra").has_value());
  EXPECT_FALSE(abex::net::parse_url("https://::1:8443").has_value());
  EXPECT_FALSE(abex::net::parse_url("https://user:pass@example.com").has_value());
  EXPECT_FALSE(abex::net::parse_url("https://bad host.com").has_value());
}

// =============================================================================
// Poller & Reactor Tests
// =============================================================================

TEST(PollerTest, WakeupBreaksBlockingPollAndNeverExposesInternalFd) {
  abex::net::Poller poller;
  std::vector<abex::net::PollReadyEvent> events;

  std::atomic<int> poll_result{-99};
  std::thread waker([&] {
    std::this_thread::sleep_for(20ms);
    poller.wakeup();
  });

  poll_result.store(poller.poll(events, 2000));
  waker.join();

  EXPECT_EQ(poll_result.load(), 0);
  EXPECT_TRUE(events.empty());
}

TEST(PollerTest, LevelTriggeredPipeReadAndModAndDel) {
  int fds[2]{-1, -1};
  ASSERT_EQ(::pipe(fds), 0);

  abex::net::Poller poller;
  ASSERT_TRUE(poller.add_fd(fds[0], abex::net::kEventRead));

  std::vector<abex::net::PollReadyEvent> events;
  EXPECT_EQ(poller.poll(events, 0), 0);

  const char byte = 'x';
  ASSERT_EQ(::write(fds[1], &byte, 1), 1);

  // Level-triggered: fires repeatedly until drained.
  ASSERT_EQ(poller.poll(events, 100), 1);
  EXPECT_EQ(events[0].fd, fds[0]);
  EXPECT_NE(events[0].events & abex::net::kEventRead, 0u);

  ASSERT_EQ(poller.poll(events, 100), 1);

  char buf = 0;
  ASSERT_EQ(::read(fds[0], &buf, 1), 1);
  EXPECT_EQ(poller.poll(events, 0), 0);

  ASSERT_TRUE(poller.mod_fd(fds[0], abex::net::kEventNone));
  ASSERT_EQ(::write(fds[1], &byte, 1), 1);
  EXPECT_EQ(poller.poll(events, 0), 0);

  ASSERT_TRUE(poller.del_fd(fds[0]));
  ::close(fds[0]);
  ::close(fds[1]);
}

TEST(ReactorTest, TimersCancelDeferAndCrossThreadPost) {
  abex::net::NetRuntime runtime;
  runtime.start();

  auto& reactor = runtime.reactor();
  EXPECT_FALSE(reactor.is_in_reactor_thread());

  // 1. Timer ordering & cancellation
  std::mutex mu;
  std::condition_variable cv;
  std::vector<int> order;
  bool canceled_fired = false;

  const std::int64_t start_ns = abex::monotonic_ns();
  std::int64_t fired_ns = 0;

  reactor.post([&] {
    EXPECT_TRUE(reactor.is_in_reactor_thread());

    const auto cancel_id =
        reactor.add_timer(15, [&] { canceled_fired = true; });
    EXPECT_TRUE(reactor.cancel_timer(cancel_id));
    EXPECT_FALSE(reactor.cancel_timer(cancel_id));

    reactor.add_timer(35, [&] {
      std::lock_guard lk(mu);
      order.push_back(2);
      fired_ns = abex::monotonic_ns();
      cv.notify_all();
    });

    reactor.add_timer(10, [&] {
      std::lock_guard lk(mu);
      order.push_back(1);
    });

    reactor.defer([&] {
      std::lock_guard lk(mu);
      order.push_back(0);
    });
  });

  {
    std::unique_lock lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, 2000ms, [&] { return order.size() == 3; }));
  }

  EXPECT_FALSE(canceled_fired);
  EXPECT_EQ(order, (std::vector<int>{0, 1, 2}));
  EXPECT_GE(fired_ns - start_ns, 25'000'000LL);

  // 2. Multi-threaded post() stress test
  constexpr int kThreads = 4;
  constexpr int kPerThread = 500;
  std::atomic<int> executed{0};
  std::atomic<bool> all_on_reactor_thread{true};

  std::vector<std::thread> producers;
  for (int t = 0; t < kThreads; ++t) {
    producers.emplace_back([&] {
      for (int i = 0; i < kPerThread; ++i) {
        reactor.post([&] {
          if (!reactor.is_in_reactor_thread()) {
            all_on_reactor_thread.store(false, std::memory_order_relaxed);
          }
          executed.fetch_add(1, std::memory_order_relaxed);
        });
      }
    });
  }
  for (auto& th : producers) {
    th.join();
  }

  ASSERT_TRUE(
      wait_until([&] { return executed.load() == kThreads * kPerThread; }));
  EXPECT_TRUE(all_on_reactor_thread.load());

  runtime.stop();
  runtime.stop();  // Idempotent stop
}

// =============================================================================
// Plaintext TCP Server & Client Integration Tests
// =============================================================================

TEST(TcpPlaintextTest, MultiClientEchoAndConnectTimeQueueing) {
  abex::net::NetRuntime runtime;
  runtime.start();
  auto& reactor = runtime.reactor();

  std::unique_ptr<abex::net::TcpServer> server;
  std::uint16_t server_port = 0;

  std::mutex srv_mu;
  std::condition_variable srv_cv;
  bool srv_ready = false;

  reactor.post([&] {
    abex::net::TcpServerConfig cfg;
    cfg.bind_host = "127.0.0.1";
    cfg.port = 0;
    server = std::make_unique<abex::net::TcpServer>(reactor, std::move(cfg));
    server->set_on_accept([](std::shared_ptr<abex::net::TcpConnection> conn) {
      conn->set_on_data([](const std::shared_ptr<abex::net::TcpConnection>& c,
                           abex::ByteBuffer& buf) {
        const auto span = buf.readable_span();
        c->send(span);
        buf.consume(span.size());
      });
    });
    ASSERT_TRUE(server->start());
    server_port = server->port();
    std::lock_guard lk(srv_mu);
    srv_ready = true;
    srv_cv.notify_all();
  });

  {
    std::unique_lock lk(srv_mu);
    ASSERT_TRUE(srv_cv.wait_for(lk, 2000ms, [&] { return srv_ready; }));
  }
  ASSERT_GT(server_port, 0);

  constexpr int kClients = 5;
  struct ClientState {
    std::unique_ptr<abex::net::TcpClient> client;
    std::mutex mu;
    std::string received;
    bool connected = false;
  };
  std::vector<std::unique_ptr<ClientState>> clients;
  for (int i = 0; i < kClients; ++i) {
    clients.push_back(std::make_unique<ClientState>());
  }

  reactor.post([&] {
    for (int i = 0; i < kClients; ++i) {
      auto* st = clients[i].get();
      abex::net::TcpClientConfig ccfg;
      ccfg.host = "127.0.0.1";
      ccfg.port = server_port;
      st->client =
          std::make_unique<abex::net::TcpClient>(reactor, std::move(ccfg));
      st->client->set_on_connected([st] {
        std::lock_guard lk(st->mu);
        st->connected = true;
      });
      st->client->set_on_data([st](abex::ByteBuffer& buf) {
        std::lock_guard lk(st->mu);
        const auto* ptr = reinterpret_cast<const char*>(buf.read_ptr());
        st->received.append(ptr, buf.readable());
        buf.consume(buf.readable());
      });
      st->client->connect();
      // Queue initial message immediately while connecting (EINPROGRESS).
      EXPECT_TRUE(st->client->send("early-" + std::to_string(i) + ";"));
    }
  });

  for (int i = 0; i < kClients; ++i) {
    auto* st = clients[i].get();
    ASSERT_TRUE(wait_until([&] {
      std::lock_guard lk(st->mu);
      return st->connected;
    }));
  }

  reactor.post([&] {
    for (int i = 0; i < kClients; ++i) {
      EXPECT_TRUE(clients[i]->client->send("second-" + std::to_string(i)));
    }
  });

  for (int i = 0; i < kClients; ++i) {
    auto* st = clients[i].get();
    const std::string expected =
        "early-" + std::to_string(i) + ";second-" + std::to_string(i);
    ASSERT_TRUE(wait_until([&] {
      std::lock_guard lk(st->mu);
      return st->received == expected;
    })) << "Client " << i << " got: " << st->received;
  }

  reactor.post([&] {
    for (auto& st : clients) {
      st->client->disconnect();
    }
    server->stop();
    server.reset();
    clients.clear();
  });

  ASSERT_TRUE(wait_until([&] { return clients.empty() && !server; }));
  runtime.stop();
}

TEST(TcpPlaintextTest, LargeOneMegabytePayloadAndByteBufferCompaction) {
  abex::net::NetRuntime runtime;
  runtime.start();
  auto& reactor = runtime.reactor();

  std::unique_ptr<abex::net::TcpServer> server;
  std::unique_ptr<abex::net::TcpClient> client;
  std::uint16_t server_port = 0;

  constexpr std::size_t kPayloadSize = 1024 * 1024;  // 1 MiB
  std::string payload(kPayloadSize, '\0');
  for (std::size_t i = 0; i < kPayloadSize; ++i) {
    payload[i] = static_cast<char>('A' + (i % 26));
  }

  std::mutex mu;
  std::string received;
  received.reserve(kPayloadSize);
  std::size_t max_read_buf_cap = 0;
  std::size_t server_max_read_buf_cap = 0;
  bool ready = false;
  bool client_connected = false;

  reactor.post([&] {
    abex::net::TcpServerConfig cfg;
    cfg.bind_host = "127.0.0.1";
    cfg.port = 0;
    server = std::make_unique<abex::net::TcpServer>(reactor, std::move(cfg));
    server->set_on_accept([&](std::shared_ptr<abex::net::TcpConnection> conn) {
      conn->set_on_data([&](const std::shared_ptr<abex::net::TcpConnection>& c,
                            abex::ByteBuffer& buf) {
        server_max_read_buf_cap =
            std::max(server_max_read_buf_cap, buf.capacity());
        c->send(buf.readable_span());
        buf.consume(buf.readable());
      });
    });
    ASSERT_TRUE(server->start());
    server_port = server->port();

    abex::net::TcpClientConfig ccfg;
    ccfg.host = "127.0.0.1";
    ccfg.port = server_port;
    client = std::make_unique<abex::net::TcpClient>(reactor, std::move(ccfg));
    client->set_on_connected([&] {
      std::lock_guard lk(mu);
      client_connected = true;
    });
    client->set_on_data([&](abex::ByteBuffer& buf) {
      std::lock_guard lk(mu);
      max_read_buf_cap = std::max(max_read_buf_cap, buf.capacity());
      received.append(reinterpret_cast<const char*>(buf.read_ptr()),
                      buf.readable());
      buf.consume(buf.readable());
    });
    client->connect();
    std::lock_guard lk(mu);
    ready = true;
  });

  ASSERT_TRUE(wait_until([&] {
    std::lock_guard lk(mu);
    return ready && client_connected;
  }));

  reactor.post([&] { ASSERT_TRUE(client->send(payload)); });

  ASSERT_TRUE(wait_until(
      [&] {
        std::lock_guard lk(mu);
        return received.size() >= kPayloadSize;
      },
      5000ms));

  {
    std::lock_guard lk(mu);
    EXPECT_EQ(received.size(), kPayloadSize);
    EXPECT_EQ(received, payload);
    // Compaction ensures read buffer does not grow to 1 MiB.
    EXPECT_LT(max_read_buf_cap, 512u * 1024u);
    EXPECT_LT(server_max_read_buf_cap, 512u * 1024u);
  }

  std::atomic<bool> cleaned{false};
  reactor.post([&] {
    client->disconnect();
    client.reset();
    server->stop();
    server.reset();
    cleaned.store(true);
  });
  ASSERT_TRUE(wait_until([&] { return cleaned.load(); }));
  runtime.stop();
}

TEST(TcpPlaintextTest, AutoReconnectWithBackoff) {
  abex::net::NetRuntime runtime;
  runtime.start();
  auto& reactor = runtime.reactor();

  // Reserve a free port by binding and immediately stopping a temporary server.
  std::uint16_t target_port = 0;
  std::atomic<bool> port_picked{false};
  reactor.post([&] {
    abex::net::TcpServerConfig cfg;
    cfg.bind_host = "127.0.0.1";
    cfg.port = 0;
    abex::net::TcpServer tmp(reactor, std::move(cfg));
    ASSERT_TRUE(tmp.start());
    target_port = tmp.port();
    tmp.stop();
    port_picked.store(true);
  });
  ASSERT_TRUE(wait_until([&] { return port_picked.load(); }));

  std::unique_ptr<abex::net::TcpClient> client;
  std::unique_ptr<abex::net::TcpServer> server;
  std::atomic<int> disconnect_events{0};
  std::atomic<bool> connected{false};

  reactor.post([&] {
    abex::net::TcpClientConfig ccfg;
    ccfg.host = "127.0.0.1";
    ccfg.port = target_port;
    ccfg.auto_reconnect = true;
    ccfg.initial_backoff_ms = 20;
    ccfg.max_backoff_ms = 80;
    ccfg.backoff_multiplier = 2.0;

    client = std::make_unique<abex::net::TcpClient>(reactor, std::move(ccfg));
    client->set_on_connected([&] { connected.store(true); });
    client->set_on_disconnected(
        [&](int, std::string_view) { disconnect_events.fetch_add(1); });
    client->connect();
  });

  // Wait for at least 2 failed reconnect attempts before starting the server.
  ASSERT_TRUE(wait_until([&] { return disconnect_events.load() >= 2; }));
  EXPECT_FALSE(connected.load());

  std::atomic<bool> server_started{false};
  reactor.post([&] {
    abex::net::TcpServerConfig scfg;
    scfg.bind_host = "127.0.0.1";
    scfg.port = target_port;
    server = std::make_unique<abex::net::TcpServer>(reactor, std::move(scfg));
    ASSERT_TRUE(server->start());
    server_started.store(true);
  });
  ASSERT_TRUE(wait_until([&] { return server_started.load(); }));

  ASSERT_TRUE(wait_until([&] { return connected.load(); }));
  EXPECT_GE(client->reconnect_attempts(), 2u);

  std::atomic<bool> cleaned{false};
  reactor.post([&] {
    client->disconnect();
    client.reset();
    server->stop();
    server.reset();
    cleaned.store(true);
  });
  ASSERT_TRUE(wait_until([&] { return cleaned.load(); }));
  runtime.stop();
}

// =============================================================================
// TLS Server & Client Integration Tests (In-Memory Ephemeral Self-Signed X.509)
// =============================================================================

TEST(TcpTlsTest, EncryptedRoundTripAndHostnameVerification) {
  const auto cert = generate_self_signed_localhost_cert();

  auto srv_tls = abex::net::TlsContext::create_server(abex::net::TlsServerConfig{
      .cert_pem = cert.cert_pem,
      .key_pem = cert.key_pem,
  });
  ASSERT_TRUE(srv_tls.has_value());

  auto cli_tls = abex::net::TlsContext::create_client(abex::net::TlsClientConfig{
      .verify_peer = true,
      .use_default_ca = false,
      .ca_pem = cert.cert_pem,
  });
  ASSERT_TRUE(cli_tls.has_value());

  abex::net::NetRuntime runtime;
  runtime.start();
  auto& reactor = runtime.reactor();

  std::unique_ptr<abex::net::TcpServer> server;
  std::uint16_t server_port = 0;
  std::atomic<bool> srv_ready{false};

  reactor.post([&] {
    abex::net::TcpServerConfig scfg;
    scfg.bind_host = "127.0.0.1";
    scfg.port = 0;
    scfg.tls_ctx = *srv_tls;
    server = std::make_unique<abex::net::TcpServer>(reactor, std::move(scfg));
    server->set_on_accept([](std::shared_ptr<abex::net::TcpConnection> conn) {
      conn->set_on_data([](const std::shared_ptr<abex::net::TcpConnection>& c,
                           abex::ByteBuffer& buf) {
        c->send(buf.readable_span());
        buf.consume(buf.readable());
      });
    });
    ASSERT_TRUE(server->start());
    server_port = server->port();
    srv_ready.store(true);
  });
  ASSERT_TRUE(wait_until([&] { return srv_ready.load(); }));

  // 1. Valid hostname ("localhost" matches SAN DNS:localhost) + 256KB TLS payload
  {
    std::unique_ptr<abex::net::TcpClient> client;
    std::mutex mu;
    std::string received;
    bool connected = false;
    bool disconnected = false;

    const std::string payload(256 * 1024, 'Z');

    reactor.post([&] {
      abex::net::TcpClientConfig ccfg;
      ccfg.host = "127.0.0.1";
      ccfg.port = server_port;
      ccfg.tls_ctx = *cli_tls;
      ccfg.tls_server_name = "localhost";
      client = std::make_unique<abex::net::TcpClient>(reactor, std::move(ccfg));
      client->set_on_connected([&] {
        std::lock_guard lk(mu);
        connected = true;
      });
      client->set_on_data([&](abex::ByteBuffer& buf) {
        std::lock_guard lk(mu);
        received.append(reinterpret_cast<const char*>(buf.read_ptr()),
                        buf.readable());
        buf.consume(buf.readable());
      });
      client->set_on_disconnected([&](int, std::string_view) {
        std::lock_guard lk(mu);
        disconnected = true;
      });
      client->connect();
      EXPECT_TRUE(client->send("tls-early-"));
    });

    ASSERT_TRUE(wait_until([&] {
      std::lock_guard lk(mu);
      return connected;
    }));
    EXPECT_FALSE(disconnected);

    reactor.post([&] { EXPECT_TRUE(client->send(payload)); });

    const std::string expected = "tls-early-" + payload;
    ASSERT_TRUE(wait_until(
        [&] {
          std::lock_guard lk(mu);
          return received.size() >= expected.size();
        },
        5000ms));
    {
      std::lock_guard lk(mu);
      EXPECT_EQ(received, expected);
    }

    std::atomic<bool> closed{false};
    reactor.post([&] {
      client->disconnect();
      client.reset();
      closed.store(true);
    });
    ASSERT_TRUE(wait_until([&] { return closed.load(); }));
  }

  // 2. Valid IP SAN ("127.0.0.1" matches SAN IP:127.0.0.1)
  {
    std::unique_ptr<abex::net::TcpClient> ip_client;
    std::atomic<bool> connected{false};

    reactor.post([&] {
      abex::net::TcpClientConfig ccfg;
      ccfg.host = "127.0.0.1";
      ccfg.port = server_port;
      ccfg.tls_ctx = *cli_tls;
      ccfg.tls_server_name = "127.0.0.1";
      ip_client =
          std::make_unique<abex::net::TcpClient>(reactor, std::move(ccfg));
      ip_client->set_on_connected([&] { connected.store(true); });
      ip_client->connect();
    });

    ASSERT_TRUE(wait_until([&] { return connected.load(); }));

    std::atomic<bool> closed{false};
    reactor.post([&] {
      ip_client->disconnect();
      ip_client.reset();
      closed.store(true);
    });
    ASSERT_TRUE(wait_until([&] { return closed.load(); }));
  }

  // 3. Hostname mismatch ("bad_host" MUST fail TLS verification)
  {
    std::unique_ptr<abex::net::TcpClient> bad_client;
    std::mutex mu;
    bool connected = false;
    bool disconnected = false;
    std::string reason;

    reactor.post([&] {
      abex::net::TcpClientConfig ccfg;
      ccfg.host = "127.0.0.1";
      ccfg.port = server_port;
      ccfg.tls_ctx = *cli_tls;
      ccfg.tls_server_name = "bad_host";
      bad_client =
          std::make_unique<abex::net::TcpClient>(reactor, std::move(ccfg));
      bad_client->set_on_connected([&] {
        std::lock_guard lk(mu);
        connected = true;
      });
      bad_client->set_on_disconnected([&](int, std::string_view msg) {
        std::lock_guard lk(mu);
        disconnected = true;
        reason = std::string(msg);
      });
      bad_client->connect();
    });

    ASSERT_TRUE(wait_until([&] {
      std::lock_guard lk(mu);
      return disconnected;
    }));
    {
      std::lock_guard lk(mu);
      EXPECT_FALSE(connected);
      EXPECT_FALSE(reason.empty());
    }

    std::atomic<bool> closed{false};
    reactor.post([&] {
      bad_client->disconnect();
      bad_client.reset();
      closed.store(true);
    });
    ASSERT_TRUE(wait_until([&] { return closed.load(); }));
  }

  std::atomic<bool> srv_stopped{false};
  reactor.post([&] {
    server->stop();
    server.reset();
    srv_stopped.store(true);
  });
  ASSERT_TRUE(wait_until([&] { return srv_stopped.load(); }));
  runtime.stop();
}

}  // namespace
