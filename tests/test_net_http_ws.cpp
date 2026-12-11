#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "net/http_client.h"
#include "net/http_server.h"
#include "net/net_runtime.h"
#include "net/tls.h"
#include "net/ws_assembler.h"
#include "net/ws_client.h"
#include "net/ws_peer.h"
#include "net/ws_server.h"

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
bool wait_until(Pred&& pred, std::chrono::milliseconds timeout = 4000ms) {
  const auto deadline = std::chrono::steady_clock::now() + timeout;
  while (std::chrono::steady_clock::now() < deadline) {
    if (pred()) {
      return true;
    }
    std::this_thread::sleep_for(5ms);
  }
  return pred();
}

int connect_blocking_localhost(std::uint16_t port) {
  const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) {
    return -1;
  }
  struct timeval tv {};
  tv.tv_sec = 3;
  tv.tv_usec = 0;
  ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

  struct sockaddr_in addr {};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(port);
  ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
  if (::connect(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) !=
      0) {
    ::close(fd);
    return -1;
  }
  return fd;
}

bool send_all_blocking(int fd, std::string_view data) {
  std::size_t off = 0;
  while (off < data.size()) {
    const ssize_t n =
        ::send(fd, data.data() + off, data.size() - off, 0);
    if (n <= 0) {
      return false;
    }
    off += static_cast<std::size_t>(n);
  }
  return true;
}

std::string recv_until_eof(int fd) {
  std::string out;
  char buf[4096];
  while (true) {
    const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
    if (n > 0) {
      out.append(buf, static_cast<std::size_t>(n));
    } else {
      break;
    }
  }
  return out;
}

std::string recv_some(int fd) {
  std::string out;
  char buf[4096];
  const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
  if (n > 0) {
    out.assign(buf, static_cast<std::size_t>(n));
  }
  return out;
}

std::string build_raw_ws_client_frame(std::uint8_t opcode, bool fin,
                                      std::string_view payload) {
  std::string frame;
  const std::uint8_t b0 =
      static_cast<std::uint8_t>((fin ? 0x80u : 0x00u) | (opcode & 0x0Fu));
  frame.push_back(static_cast<char>(b0));

  const std::size_t len = payload.size();
  if (len < 126) {
    frame.push_back(static_cast<char>(0x80u | static_cast<std::uint8_t>(len)));
  } else if (len <= 65535) {
    frame.push_back(static_cast<char>(0x80u | 126u));
    frame.push_back(static_cast<char>((len >> 8) & 0xFFu));
    frame.push_back(static_cast<char>(len & 0xFFu));
  } else {
    frame.push_back(static_cast<char>(0x80u | 127u));
    for (int shift = 56; shift >= 0; shift -= 8) {
      frame.push_back(static_cast<char>((static_cast<std::uint64_t>(len) >> shift) & 0xFFu));
    }
  }

  const std::uint8_t mask[4] = {0x12, 0x34, 0x56, 0x78};
  frame.append(reinterpret_cast<const char*>(mask), 4);
  for (std::size_t i = 0; i < len; ++i) {
    frame.push_back(
        static_cast<char>(static_cast<std::uint8_t>(payload[i]) ^ mask[i & 3u]));
  }
  return frame;
}

// =============================================================================
// WsAssembler Tests
// =============================================================================

TEST(WsAssemblerTest, ReassemblesFragmentedTextInterleavedWithControlFrames) {
  abex::net::WsAssembler assembler(1024, 256);
  const std::size_t initial_cap = assembler.buffer_capacity();
  ASSERT_GE(initial_cap, 256u);

  // Start fragmented text message: "{"op":"send_"
  ASSERT_TRUE(
      assembler.on_frame_start(abex::net::WsAssembler::kOpcodeText, 12));
  const std::string part1 = R"({"op":"send_)";
  ASSERT_TRUE(assembler.on_frame_chunk(
      reinterpret_cast<const std::uint8_t*>(part1.data()), part1.size()));
  assembler.on_frame_end();

  // Interleaved PING control frame with payload "heartbeat-123"
  ASSERT_TRUE(
      assembler.on_frame_start(abex::net::WsAssembler::kOpcodePing, 13));
  const std::string ping_payload = "heartbeat-123";
  ASSERT_TRUE(assembler.on_frame_chunk(
      reinterpret_cast<const std::uint8_t*>(ping_payload.data()),
      ping_payload.size()));
  assembler.on_frame_end();

  // Interleaved PONG control frame
  ASSERT_TRUE(
      assembler.on_frame_start(abex::net::WsAssembler::kOpcodePong, 4));
  const std::string pong_payload = "pong";
  ASSERT_TRUE(assembler.on_frame_chunk(
      reinterpret_cast<const std::uint8_t*>(pong_payload.data()),
      pong_payload.size()));
  assembler.on_frame_end();

  // Continuation frame completing the JSON text message
  ASSERT_TRUE(assembler.on_frame_start(
      abex::net::WsAssembler::kOpcodeContinuation, 7));
  const std::string part2 = R"(order"})";
  ASSERT_TRUE(assembler.on_frame_chunk(
      reinterpret_cast<const std::uint8_t*>(part2.data()), part2.size()));
  assembler.on_frame_end();

  EXPECT_EQ(assembler.message_opcode(), abex::net::WsAssembler::kOpcodeText);
  EXPECT_EQ(assembler.payload(), R"({"op":"send_order"})");
  EXPECT_EQ(assembler.buffer_capacity(), initial_cap);
  assembler.finish_message();
  EXPECT_FALSE(assembler.in_message());
  EXPECT_EQ(assembler.buffer_capacity(), initial_cap);

  // Subsequent steady-state message reuses the exact same allocation.
  ASSERT_TRUE(
      assembler.on_frame_start(abex::net::WsAssembler::kOpcodeText, 5));
  const std::string msg2 = "hello";
  ASSERT_TRUE(assembler.on_frame_chunk(
      reinterpret_cast<const std::uint8_t*>(msg2.data()), msg2.size()));
  assembler.on_frame_end();
  EXPECT_EQ(assembler.payload(), "hello");
  EXPECT_EQ(assembler.buffer_capacity(), initial_cap);
}

TEST(WsAssemblerTest, EnforcesCumulativeMaxMessageBytes) {
  abex::net::WsAssembler assembler(16, 64);

  // Fragment 1: 10 bytes (allowed)
  ASSERT_TRUE(
      assembler.on_frame_start(abex::net::WsAssembler::kOpcodeText, 10));
  const std::string frag1(10, 'a');
  ASSERT_TRUE(assembler.on_frame_chunk(
      reinterpret_cast<const std::uint8_t*>(frag1.data()), frag1.size()));
  assembler.on_frame_end();

  // Interleaved ping of 100 bytes must NOT count against data max_message_bytes
  ASSERT_TRUE(
      assembler.on_frame_start(abex::net::WsAssembler::kOpcodePing, 100));
  const std::string ping(100, 'p');
  ASSERT_TRUE(assembler.on_frame_chunk(
      reinterpret_cast<const std::uint8_t*>(ping.data()), ping.size()));
  assembler.on_frame_end();

  // Fragment 2: 7 bytes -> cumulative 17 > 16 -> overflow!
  EXPECT_FALSE(assembler.on_frame_start(
      abex::net::WsAssembler::kOpcodeContinuation, 7));
  EXPECT_TRUE(assembler.overflowed());

  // Huge payload_length integer-overflow check
  assembler.reset();
  EXPECT_FALSE(assembler.on_frame_start(
      abex::net::WsAssembler::kOpcodeBinary,
      std::numeric_limits<std::uint64_t>::max()));
  EXPECT_TRUE(assembler.overflowed());
}

// =============================================================================
// HttpServer & HttpClient Tests
// =============================================================================

TEST(HttpServerTest, GetWithJsonBodyQueryParamsPostAndAsyncWorkerRespond) {
  abex::net::NetRuntime runtime;
  runtime.start();

  abex::net::HttpServerConfig cfg;
  cfg.max_body_bytes = 64;
  cfg.max_head_bytes = 2048;
  abex::net::HttpServer server(runtime.reactor(), cfg);

  server.get("/order", [](abex::net::HttpRequest req,
                          abex::net::HttpRespondFn respond) {
    const auto cid = req.query_param("clientOrderId").value_or("");
    const auto sym = req.query_param("symbol").value_or("");
    const std::string body =
        R"({"cid":")" + std::string(cid) + R"(","sym":")" + std::string(sym) +
        R"(","reqBody":)" + (req.body.empty() ? "null" : req.body) + "}";
    respond(abex::net::HttpResponse::json(200, body));
  });

  std::thread worker;
  server.post("/send_order", [&](abex::net::HttpRequest req,
                                 abex::net::HttpRespondFn respond) {
    // Marshal response asynchronously to a separate worker thread and verify
    // at-most-once guarantee by invoking respond twice.
    if (worker.joinable()) {
      worker.join();
    }
    worker = std::thread([body = std::move(req.body),
                          respond = std::move(respond)]() mutable {
      std::this_thread::sleep_for(15ms);
      respond(abex::net::HttpResponse::json(201, R"({"echo":)" + body + "}"));
      respond(abex::net::HttpResponse::json(500, R"({"duplicate":true})"));
    });
  });

  std::string err;
  ASSERT_TRUE(server.start(&err)) << err;
  ASSERT_GT(server.port(), 0);

  abex::net::HttpClientConfig client_cfg;
  client_cfg.base_url = "http://127.0.0.1:" + std::to_string(server.port());
  abex::net::HttpClient client(runtime.reactor(), client_cfg);

  // 1. GET with query params AND JSON body
  {
    std::mutex mu;
    std::condition_variable cv;
    bool done = false;
    abex::net::HttpClientResponse resp;

    abex::net::HttpClientRequest req;
    req.method = "GET";
    req.path = "/order?clientOrderId=ord%2D1&symbol=BTC%20PERP";
    req.headers.push_back({"Content-Type", "application/json"});
    req.body = R"({"includeTrades":true})";

    client.request(std::move(req), [&](abex::net::HttpClientResponse r) {
      std::lock_guard lk(mu);
      resp = std::move(r);
      done = true;
      cv.notify_one();
    });

    std::unique_lock lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, 3s, [&] { return done; }));
    ASSERT_TRUE(resp.ok) << resp.error;
    EXPECT_EQ(resp.status_code, 200);
    EXPECT_EQ(
        resp.body,
        R"({"cid":"ord-1","sym":"BTC PERP","reqBody":{"includeTrades":true}})");
  }

  // 2. POST handled asynchronously on worker thread over keep-alive connection
  {
    std::mutex mu;
    std::condition_variable cv;
    bool done = false;
    abex::net::HttpClientResponse resp;

    client.post("/send_order", {{"Content-Type", "application/json"}},
                R"({"qty":"0.5"})", [&](abex::net::HttpClientResponse r) {
                  std::lock_guard lk(mu);
                  resp = std::move(r);
                  done = true;
                  cv.notify_one();
                });

    std::unique_lock lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, 3s, [&] { return done; }));
    ASSERT_TRUE(resp.ok) << resp.error;
    EXPECT_EQ(resp.status_code, 201);
    EXPECT_EQ(resp.body, R"({"echo":{"qty":"0.5"}})");
  }

  // 3. 404 Not Found and 405 Method Not Allowed
  {
    std::mutex mu;
    std::condition_variable cv;
    int done_count = 0;
    abex::net::HttpClientResponse r404, r405;

    client.get("/unknown", [&](abex::net::HttpClientResponse r) {
      std::lock_guard lk(mu);
      r404 = std::move(r);
      ++done_count;
      cv.notify_one();
    });
    client.get("/send_order", [&](abex::net::HttpClientResponse r) {
      std::lock_guard lk(mu);
      r405 = std::move(r);
      ++done_count;
      cv.notify_one();
    });

    std::unique_lock lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, 3s, [&] { return done_count == 2; }));
    EXPECT_TRUE(r404.ok);
    EXPECT_EQ(r404.status_code, 404);
    EXPECT_TRUE(r405.ok);
    EXPECT_EQ(r405.status_code, 405);
    EXPECT_EQ(r405.header("Allow").value_or(""), "POST");
  }

  // 4. 413 Payload Too Large (exceeds max_body_bytes = 64)
  {
    std::mutex mu;
    std::condition_variable cv;
    bool done = false;
    abex::net::HttpClientResponse r413;

    client.post("/send_order", {}, std::string(128, 'x'),
                [&](abex::net::HttpClientResponse r) {
                  std::lock_guard lk(mu);
                  r413 = std::move(r);
                  done = true;
                  cv.notify_one();
                });

    std::unique_lock lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, 3s, [&] { return done; }));
    EXPECT_TRUE(r413.ok) << r413.error;
    EXPECT_EQ(r413.status_code, 413);
  }

  // 5. Raw chunked POST body (within limit -> 201, over limit -> 413)
  {
    const int fd = connect_blocking_localhost(server.port());
    ASSERT_GE(fd, 0);
    ASSERT_TRUE(send_all_blocking(
        fd, "POST /send_order HTTP/1.1\r\nHost: localhost\r\n"
            "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            "6\r\n{\"a\":1\r\n1\r\n}\r\n0\r\n\r\n"));
    const std::string resp = recv_until_eof(fd);
    ::close(fd);
    EXPECT_NE(resp.find("201 Created"), std::string::npos) << resp;
    EXPECT_NE(resp.find(R"({"echo":{"a":1}})"), std::string::npos) << resp;
  }
  {
    const int fd = connect_blocking_localhost(server.port());
    ASSERT_GE(fd, 0);
    const std::string big_chunk(80, 'z');
    ASSERT_TRUE(send_all_blocking(
        fd, "POST /send_order HTTP/1.1\r\nHost: localhost\r\n"
            "Transfer-Encoding: chunked\r\n\r\n50\r\n" +
                big_chunk + "\r\n0\r\n\r\n"));
    const std::string resp = recv_until_eof(fd);
    ::close(fd);
    EXPECT_NE(resp.find("413 "), std::string::npos) << resp;
  }

  if (worker.joinable()) {
    worker.join();
  }
  client.close();
  server.stop();
}

TEST(HttpServerTest, EnforcesMaxHeadBytesTimeoutAndMaxConns) {
  abex::net::NetRuntime runtime;
  runtime.start();

  abex::net::HttpServerConfig cfg;
  cfg.max_head_bytes = 128;
  cfg.head_timeout_ms = 60;
  cfg.max_conns = 1;
  abex::net::HttpServer server(runtime.reactor(), cfg);

  server.get("/hold", [](abex::net::HttpRequest, abex::net::HttpRespondFn) {
    // Hold open without responding to keep 1 connection slot occupied.
  });

  ASSERT_TRUE(server.start());
  const std::uint16_t port = server.port();

  // 1. 431 Request Header Fields Too Large
  {
    const int fd = connect_blocking_localhost(port);
    ASSERT_GE(fd, 0);
    const std::string huge_req =
        "GET /hold HTTP/1.1\r\nHost: localhost\r\nX-Big: " +
        std::string(256, 'A') + "\r\n\r\n";
    ASSERT_TRUE(send_all_blocking(fd, huge_req));
    const std::string resp = recv_until_eof(fd);
    ::close(fd);
    EXPECT_NE(resp.find("431 "), std::string::npos) << resp;
    ASSERT_TRUE(
        wait_until([&] { return server.active_connection_count() == 0; }));
  }

  // 2. 408 Request Timeout on partial header
  {
    const int fd = connect_blocking_localhost(port);
    ASSERT_GE(fd, 0);
    ASSERT_TRUE(send_all_blocking(fd, "GET /hold HTTP/1.1\r\nHost: local"));
    const std::string resp = recv_until_eof(fd);
    ::close(fd);
    EXPECT_NE(resp.find("408 "), std::string::npos) << resp;
    ASSERT_TRUE(
        wait_until([&] { return server.active_connection_count() == 0; }));
  }

  // 3. 503 Service Unavailable when max_conns = 1 is occupied
  {
    const int fd1 = connect_blocking_localhost(port);
    ASSERT_GE(fd1, 0);
    ASSERT_TRUE(
        send_all_blocking(fd1, "GET /hold HTTP/1.1\r\nHost: localhost\r\n\r\n"));
    ASSERT_TRUE(wait_until([&] { return server.active_connection_count() >= 1; }));

    const int fd2 = connect_blocking_localhost(port);
    ASSERT_GE(fd2, 0);
    const std::string resp2 = recv_until_eof(fd2);
    ::close(fd2);
    ::close(fd1);
    EXPECT_NE(resp2.find("503 "), std::string::npos) << resp2;
    EXPECT_GE(server.rejected_over_max_conns(), 1u);
  }

  server.stop();
}

TEST(HttpClientTest, HttpsTlsRoundTripChunkedResponseAndTimeout) {
  const auto cert = generate_self_signed_localhost_cert();
  auto srv_tls = abex::net::TlsContext::create_server(
      abex::net::TlsServerConfig{.cert_pem = cert.cert_pem,
                                 .key_pem = cert.key_pem});
  ASSERT_TRUE(srv_tls.has_value());

  auto cli_tls = abex::net::TlsContext::create_client(
      abex::net::TlsClientConfig{.verify_peer = true,
                                 .use_default_ca = false,
                                 .ca_pem = cert.cert_pem});
  ASSERT_TRUE(cli_tls.has_value());

  abex::net::NetRuntime runtime;
  runtime.start();

  // 1. HTTPS GET + POST round-trip
  abex::net::HttpServerConfig srv_cfg;
  srv_cfg.tls_ctx = *srv_tls;
  abex::net::HttpServer https_server(runtime.reactor(), srv_cfg);

  https_server.get("/api/v2/public/get_time",
                   [](abex::net::HttpRequest, abex::net::HttpRespondFn respond) {
                     respond(abex::net::HttpResponse::json(
                         200, R"({"result":1700000000123})"));
                   });
  https_server.post("/api/v2/private/buy",
                    [](abex::net::HttpRequest req,
                       abex::net::HttpRespondFn respond) {
                      respond(abex::net::HttpResponse::json(
                          200, R"({"posted":)" + req.body + "}"));
                    });

  ASSERT_TRUE(https_server.start());

  {
    abex::net::HttpClientConfig cli_cfg;
    cli_cfg.base_url =
        "https://127.0.0.1:" + std::to_string(https_server.port());
    cli_cfg.tls_ctx = *cli_tls;
    cli_cfg.tls_server_name = "localhost";
    abex::net::HttpClient https_client(runtime.reactor(), cli_cfg);

    std::mutex mu;
    std::condition_variable cv;
    int done = 0;
    abex::net::HttpClientResponse r1, r2;

    https_client.get("/api/v2/public/get_time",
                     [&](abex::net::HttpClientResponse r) {
                       std::lock_guard lk(mu);
                       r1 = std::move(r);
                       ++done;
                       cv.notify_one();
                     });
    https_client.post("/api/v2/private/buy", R"({"amount":100})",
                      [&](abex::net::HttpClientResponse r) {
                        std::lock_guard lk(mu);
                        r2 = std::move(r);
                        ++done;
                        cv.notify_one();
                      });

    std::unique_lock lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, 4s, [&] { return done == 2; }));
    ASSERT_TRUE(r1.ok) << r1.error;
    EXPECT_EQ(r1.status_code, 200);
    EXPECT_EQ(r1.body, R"({"result":1700000000123})");

    ASSERT_TRUE(r2.ok) << r2.error;
    EXPECT_EQ(r2.status_code, 200);
    EXPECT_EQ(r2.body, R"({"posted":{"amount":100}})");
    https_client.close();
  }
  https_server.stop();

  // 2. Chunked Transfer-Encoding response + request timeout recovery
  abex::net::TcpServer raw_server(runtime.reactor(), abex::net::TcpServerConfig{});
  std::atomic<int> req_index{0};
  raw_server.set_on_accept([&](std::shared_ptr<abex::net::TcpConnection> conn) {
    conn->set_on_data([conn, &req_index](const std::shared_ptr<abex::net::TcpConnection>& c,
                                         abex::ByteBuffer& buf) {
      const std::string_view sv(
          reinterpret_cast<const char*>(buf.read_ptr()), buf.readable());
      if (sv.find("\r\n\r\n") == std::string_view::npos) {
        return;
      }
      buf.consume(buf.readable());
      const int idx = req_index.fetch_add(1);
      if (idx == 0) {
        // Chunked response split into two sends
        c->send("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                "5\r\nhello\r\n");
        c->send("6\r\n world\r\n0\r\n\r\n");
      } else if (idx == 1) {
        // Stall intentionally to trigger client timeout
      } else {
        c->send("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nrecovered");
      }
    });
  });
  ASSERT_TRUE(raw_server.start());

  abex::net::HttpClientConfig raw_cli_cfg;
  raw_cli_cfg.base_url =
      "http://127.0.0.1:" + std::to_string(raw_server.port());
  abex::net::HttpClient raw_client(runtime.reactor(), raw_cli_cfg);

  {
    std::mutex mu;
    std::condition_variable cv;
    bool done = false;
    abex::net::HttpClientResponse r_chunked;
    raw_client.get("/chunked", [&](abex::net::HttpClientResponse r) {
      std::lock_guard lk(mu);
      r_chunked = std::move(r);
      done = true;
      cv.notify_one();
    });
    std::unique_lock lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, 3s, [&] { return done; }));
    ASSERT_TRUE(r_chunked.ok) << r_chunked.error;
    EXPECT_EQ(r_chunked.body, "hello world");
  }

  {
    std::mutex mu;
    std::condition_variable cv;
    int done = 0;
    abex::net::HttpClientResponse r_timeout, r_recovered;

    abex::net::HttpClientRequest slow_req;
    slow_req.method = "GET";
    slow_req.path = "/slow";
    slow_req.timeout_ms = 60;
    raw_client.request(std::move(slow_req),
                       [&](abex::net::HttpClientResponse r) {
                         std::lock_guard lk(mu);
                         r_timeout = std::move(r);
                         ++done;
                         cv.notify_one();
                       });

    raw_client.get("/after", [&](abex::net::HttpClientResponse r) {
      std::lock_guard lk(mu);
      r_recovered = std::move(r);
      ++done;
      cv.notify_one();
    });

    std::unique_lock lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, 3s, [&] { return done == 2; }));
    EXPECT_FALSE(r_timeout.ok);
    EXPECT_TRUE(r_timeout.timed_out);
    ASSERT_TRUE(r_recovered.ok) << r_recovered.error;
    EXPECT_EQ(r_recovered.body, "recovered");
  }

  raw_client.close();
  raw_server.stop();
}

// =============================================================================
// WsServer & WsClient Tests
// =============================================================================

TEST(WebSocketTest, PlaintextAndTlsRoundTripPingPongAndQueryParams) {
  const auto cert = generate_self_signed_localhost_cert();
  auto srv_tls = abex::net::TlsContext::create_server(
      abex::net::TlsServerConfig{.cert_pem = cert.cert_pem,
                                 .key_pem = cert.key_pem});
  ASSERT_TRUE(srv_tls.has_value());

  auto cli_tls = abex::net::TlsContext::create_client(
      abex::net::TlsClientConfig{.verify_peer = true,
                                 .use_default_ca = false,
                                 .ca_pem = cert.cert_pem});
  ASSERT_TRUE(cli_tls.has_value());

  for (bool use_tls : {false, true}) {
    abex::net::NetRuntime runtime;
    runtime.start();

    abex::net::WsServerConfig srv_cfg;
    srv_cfg.allowed_path = "/ws";
    if (use_tls) {
      srv_cfg.tls_ctx = *srv_tls;
    }
    abex::net::WsServer server(runtime.reactor(), srv_cfg);

    std::mutex srv_mu;
    std::string seen_venue;
    std::string seen_snapshot;
    std::vector<std::string> server_msgs;

    server.set_on_connect(
        [&](const std::shared_ptr<abex::net::WsServerSession>& sess,
            const abex::net::WsUpgradeRequest& req) {
          std::lock_guard lk(srv_mu);
          seen_venue = std::string(req.query_param("venue").value_or(""));
          seen_snapshot = std::string(req.query_param("snapshot").value_or(""));
          sess->send_text(R"({"type":"SNAPSHOT"})");
        });

    server.set_on_message(
        [&](const std::shared_ptr<abex::net::WsServerSession>& sess,
            std::uint8_t opcode, std::string_view payload) {
          EXPECT_EQ(opcode, abex::net::WsAssembler::kOpcodeText);
          {
            std::lock_guard lk(srv_mu);
            server_msgs.emplace_back(payload);
          }
          sess->send_text("ack:" + std::string(payload));
        });

    ASSERT_TRUE(server.start());

    abex::net::WsClientConfig cli_cfg;
    cli_cfg.url = std::string(use_tls ? "wss" : "ws") + "://127.0.0.1:" +
                  std::to_string(server.port()) +
                  "/ws?venue=BINANCE&snapshot=true";
    if (use_tls) {
      cli_cfg.tls_ctx = *cli_tls;
      cli_cfg.tls_server_name = "localhost";
    }
    cli_cfg.auto_reconnect = false;
    abex::net::WsClient client(runtime.reactor(), cli_cfg);

    std::mutex cli_mu;
    std::atomic<bool> opened{false};
    std::vector<std::string> client_msgs;
    std::vector<std::string> pongs;

    client.set_on_open([&] { opened.store(true); });
    client.set_on_message([&](std::uint8_t opcode, std::string_view payload) {
      EXPECT_EQ(opcode, abex::net::WsAssembler::kOpcodeText);
      std::lock_guard lk(cli_mu);
      client_msgs.emplace_back(payload);
    });
    client.set_on_pong([&](std::string_view payload) {
      std::lock_guard lk(cli_mu);
      pongs.emplace_back(payload);
    });

    client.connect();
    ASSERT_TRUE(wait_until([&] { return opened.load(); }));
    ASSERT_TRUE(wait_until([&] {
      std::lock_guard lk(cli_mu);
      return !client_msgs.empty();
    }));

    EXPECT_TRUE(client.send_ping("keepalive-1"));
    EXPECT_TRUE(client.send_text("order-cmd-1"));

    ASSERT_TRUE(wait_until([&] {
      std::lock_guard lk(cli_mu);
      return client_msgs.size() >= 2 && !pongs.empty();
    }));

    {
      std::lock_guard lk(srv_mu);
      EXPECT_EQ(seen_venue, "BINANCE");
      EXPECT_EQ(seen_snapshot, "true");
      ASSERT_EQ(server_msgs.size(), 1u);
      EXPECT_EQ(server_msgs[0], "order-cmd-1");
    }
    {
      std::lock_guard lk(cli_mu);
      EXPECT_EQ(client_msgs[0], R"({"type":"SNAPSHOT"})");
      EXPECT_EQ(client_msgs[1], "ack:order-cmd-1");
      EXPECT_EQ(pongs[0], "keepalive-1");
    }

    client.disconnect();
    server.stop();
  }
}

TEST(WebSocketTest, UpgradeValidationAndFragmentedWireFramesAndReconnect) {
  abex::net::NetRuntime runtime;
  runtime.start();

  abex::net::WsServerConfig cfg;
  cfg.allowed_path = "/ws";
  cfg.max_message_bytes = 64;
  abex::net::WsServer server(runtime.reactor(), cfg);

  std::mutex mu;
  std::vector<std::string> received;
  std::atomic<int> connect_count{0};
  std::shared_ptr<abex::net::WsServerSession> latest_session;

  server.set_on_connect(
      [&](const std::shared_ptr<abex::net::WsServerSession>& sess,
          const abex::net::WsUpgradeRequest&) {
        connect_count.fetch_add(1);
        std::lock_guard lk(mu);
        latest_session = sess;
      });
  server.set_on_message(
      [&](const std::shared_ptr<abex::net::WsServerSession>& sess,
          std::uint8_t, std::string_view payload) {
        {
          std::lock_guard lk(mu);
          received.emplace_back(payload);
        }
        sess->send_text("echo:" + std::string(payload));
      });

  ASSERT_TRUE(server.start());
  const std::uint16_t port = server.port();

  // 1. Invalid Upgrade version -> 426 Upgrade Required
  {
    const int fd = connect_blocking_localhost(port);
    ASSERT_GE(fd, 0);
    ASSERT_TRUE(send_all_blocking(
        fd, "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
            "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            "Sec-WebSocket-Version: 8\r\n\r\n"));
    const std::string resp = recv_until_eof(fd);
    ::close(fd);
    EXPECT_NE(resp.find("426 Upgrade Required"), std::string::npos) << resp;
    EXPECT_NE(resp.find("Sec-WebSocket-Version: 13"), std::string::npos);
  }

  // 2. Wrong path -> 404 Not Found
  {
    const int fd = connect_blocking_localhost(port);
    ASSERT_GE(fd, 0);
    ASSERT_TRUE(send_all_blocking(
        fd, "GET /wrong HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
            "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"));
    const std::string resp = recv_until_eof(fd);
    ::close(fd);
    EXPECT_NE(resp.find("404 Not Found"), std::string::npos) << resp;
  }

  // 3. Raw fragmented text frames interleaved with PING + oversized 1009 close
  {
    const int fd = connect_blocking_localhost(port);
    ASSERT_GE(fd, 0);
    const std::string key = "dGhlIHNhbXBsZSBub25jZQ==";
    ASSERT_TRUE(send_all_blocking(
        fd, "GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
            "Connection: Upgrade\r\nSec-WebSocket-Key: " +
                key + "\r\nSec-WebSocket-Version: 13\r\n\r\n"));
    const std::string upgrade_resp = recv_some(fd);
    ASSERT_NE(upgrade_resp.find("101 Switching Protocols"), std::string::npos);
    ASSERT_NE(upgrade_resp.find(abex::net::compute_websocket_accept(key)),
              std::string::npos);

    // Send fragmented message ("frag1-" + interleaved PING + "frag2")
    const std::string f1 = build_raw_ws_client_frame(0x1, false, "frag1-");
    const std::string ping = build_raw_ws_client_frame(0x9, true, "ping!");
    const std::string f2 = build_raw_ws_client_frame(0x0, true, "frag2");
    ASSERT_TRUE(send_all_blocking(fd, f1 + ping + f2));

    ASSERT_TRUE(wait_until([&] {
      std::lock_guard lk(mu);
      return !received.empty();
    }));
    {
      std::lock_guard lk(mu);
      EXPECT_EQ(received[0], "frag1-frag2");
    }

    // Send oversized fragmented message (> 64 bytes) -> expect 1009 close frame
    const std::string big1 =
        build_raw_ws_client_frame(0x1, false, std::string(40, 'a'));
    const std::string big2 =
        build_raw_ws_client_frame(0x0, true, std::string(40, 'b'));
    ASSERT_TRUE(send_all_blocking(fd, big1 + big2));
    const std::string tail = recv_until_eof(fd);
    ::close(fd);
    // Server close frame contains network-order 1009 (0x03, 0xF1)
    EXPECT_NE(tail.find("\x03\xf1"), std::string::npos);
  }

  // 4. Client auto-reconnect with exponential backoff when server drops session
  {
    abex::net::WsClientConfig cli_cfg;
    cli_cfg.url = "ws://127.0.0.1:" + std::to_string(port) + "/ws";
    cli_cfg.auto_reconnect = true;
    cli_cfg.initial_backoff_ms = 20;
    cli_cfg.max_backoff_ms = 80;
    abex::net::WsClient client(runtime.reactor(), cli_cfg);

    std::atomic<int> open_count{0};
    client.set_on_open([&] { open_count.fetch_add(1); });
    client.connect();

    ASSERT_TRUE(wait_until([&] { return open_count.load() == 1; }));

    // Force close server session to trigger client reconnect
    {
      std::lock_guard lk(mu);
      ASSERT_NE(latest_session, nullptr);
      latest_session->close(1001, "restart");
    }

    ASSERT_TRUE(wait_until([&] { return open_count.load() >= 2; }));
    EXPECT_GE(client.reconnect_attempts(), 1u);
    client.disconnect();
  }

  server.stop();
}

TEST(WebSocketTest, SlowConsumerBackpressureClosesWith1013WithoutDroppingFrames) {
  abex::net::NetRuntime runtime;
  runtime.start();

  abex::net::WsServerConfig srv_cfg;
  srv_cfg.allowed_path = "/ws";
  srv_cfg.max_outbound_queue = 8;  // Small BoundedRing capacity to test overflow
  abex::net::WsServer server(runtime.reactor(), srv_cfg);

  std::mutex srv_mu;
  std::shared_ptr<abex::net::WsServerSession> slow_sess;
  std::shared_ptr<abex::net::WsServerSession> healthy_sess;
  std::atomic<int> backpressure_callbacks{0};
  std::atomic<std::uint16_t> server_disconnect_code{0};

  server.set_on_connect(
      [&](const std::shared_ptr<abex::net::WsServerSession>& sess,
          const abex::net::WsUpgradeRequest& req) {
        std::lock_guard lk(srv_mu);
        if (req.query_param("role").value_or("") == "slow") {
          slow_sess = sess;
        } else {
          healthy_sess = sess;
        }
      });

  server.set_on_backpressure_close(
      [&](const std::shared_ptr<abex::net::WsServerSession>&) {
        backpressure_callbacks.fetch_add(1);
      });

  server.set_on_disconnect(
      [&](const std::shared_ptr<abex::net::WsServerSession>& sess,
          std::uint16_t code, std::string_view) {
        std::lock_guard lk(srv_mu);
        if (slow_sess && sess->id() == slow_sess->id()) {
          server_disconnect_code.store(code);
        }
      });

  ASSERT_TRUE(server.start());
  const std::string base =
      "ws://127.0.0.1:" + std::to_string(server.port()) + "/ws";

  // Connect healthy client and slow client
  abex::net::WsClient healthy_client(
      runtime.reactor(),
      abex::net::WsClientConfig{.url = base + "?role=healthy",
                                .auto_reconnect = false});
  abex::net::WsClient slow_client(
      runtime.reactor(),
      abex::net::WsClientConfig{.url = base + "?role=slow",
                                .auto_reconnect = false});

  std::mutex cli_mu;
  std::vector<std::string> healthy_msgs;
  std::vector<std::string> slow_msgs;
  std::atomic<bool> slow_closed{false};
  std::atomic<std::uint16_t> slow_close_code{0};
  std::string slow_close_reason;

  healthy_client.set_on_message([&](std::uint8_t, std::string_view payload) {
    std::lock_guard lk(cli_mu);
    healthy_msgs.emplace_back(payload);
  });
  slow_client.set_on_message([&](std::uint8_t, std::string_view payload) {
    std::lock_guard lk(cli_mu);
    slow_msgs.emplace_back(payload);
  });
  slow_client.set_on_close([&](std::uint16_t code, std::string_view reason) {
    std::lock_guard lk(cli_mu);
    slow_close_code.store(code);
    slow_close_reason.assign(reason);
    slow_closed.store(true);
  });

  healthy_client.connect();
  slow_client.connect();

  ASSERT_TRUE(wait_until([&] {
    std::lock_guard lk(srv_mu);
    return slow_sess != nullptr && healthy_sess != nullptr &&
           healthy_client.is_open() && slow_client.is_open();
  }));

  // Burst 20 messages onto slow_sess in a single reactor task so BoundedRing
  // (capacity = 8) fills past limit on the 9th try_push() without dropping
  // oldest frames, triggering immediate 1013 close.
  std::shared_ptr<abex::net::WsServerSession> slow_ptr;
  std::shared_ptr<abex::net::WsServerSession> healthy_ptr;
  {
    std::lock_guard lk(srv_mu);
    slow_ptr = slow_sess;
    healthy_ptr = healthy_sess;
  }

  std::atomic<int> accepted_before_overflow{0};
  runtime.reactor().post([&] {
    for (int i = 0; i < 20; ++i) {
      if (slow_ptr->send_text("seq-" + std::to_string(i))) {
        accepted_before_overflow.fetch_add(1);
      }
    }
    healthy_ptr->send_text("healthy-ok");
  });

  ASSERT_TRUE(wait_until([&] { return slow_closed.load(); }));
  ASSERT_TRUE(wait_until([&] {
    std::lock_guard lk(cli_mu);
    return !healthy_msgs.empty();
  }));

  EXPECT_EQ(accepted_before_overflow.load(), 8);
  EXPECT_EQ(slow_ptr->overflow_count(), 1u);
  EXPECT_GE(server.total_overflow_count(), 1u);
  EXPECT_EQ(backpressure_callbacks.load(), 1);
  EXPECT_EQ(slow_close_code.load(), 1013u);
  EXPECT_EQ(slow_close_reason, "Try Again Later");
  EXPECT_EQ(server_disconnect_code.load(), 1013u);

  // Verify NO oldest frames were dropped: client received strict prefix seq-0..seq-7
  {
    std::lock_guard lk(cli_mu);
    ASSERT_EQ(slow_msgs.size(), 8u);
    for (std::size_t i = 0; i < slow_msgs.size(); ++i) {
      EXPECT_EQ(slow_msgs[i], "seq-" + std::to_string(i));
    }
    ASSERT_EQ(healthy_msgs.size(), 1u);
    EXPECT_EQ(healthy_msgs[0], "healthy-ok");
  }
  EXPECT_TRUE(healthy_client.is_open());

  healthy_client.disconnect();
  slow_client.disconnect();
  server.stop();
}

TEST(WebSocketTest, PingWatchdogAndIdleTimeout) {
  abex::net::NetRuntime runtime;
  runtime.start();

  // Raw TcpServer that speaks HTTP 101 Upgrade but never sends WS frames/pongs
  // so client's idle_timeout_ms triggers cleanly, and also verifies periodic
  // client ping frames are transmitted.
  abex::net::TcpServer silent_srv(runtime.reactor(), abex::net::TcpServerConfig{});
  std::atomic<bool> saw_ping_bytes{false};
  silent_srv.set_on_accept([&](std::shared_ptr<abex::net::TcpConnection> conn) {
    conn->set_on_data([&saw_ping_bytes](
                          const std::shared_ptr<abex::net::TcpConnection>& c,
                          abex::ByteBuffer& buf) {
      const std::string_view sv(
          reinterpret_cast<const char*>(buf.read_ptr()), buf.readable());
      const std::size_t hdr_end = sv.find("\r\n\r\n");
      if (hdr_end != std::string_view::npos) {
        const std::string key_hdr = "Sec-WebSocket-Key: ";
        const std::size_t kpos = sv.find(key_hdr);
        if (kpos != std::string_view::npos) {
          const std::size_t kend = sv.find("\r\n", kpos);
          const std::string_view key =
              sv.substr(kpos + key_hdr.size(), kend - (kpos + key_hdr.size()));
          const std::string accept = abex::net::compute_websocket_accept(key);
          c->send("HTTP/1.1 101 Switching Protocols\r\n"
                  "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                  "Sec-WebSocket-Accept: " +
                  accept + "\r\n\r\n");
          buf.consume(hdr_end + 4);
          return;
        }
      }
      if (buf.readable() > 0) {
        // Masked client PING frame starts with 0x89
        if (static_cast<std::uint8_t>(buf.read_ptr()[0]) == 0x89u) {
          saw_ping_bytes.store(true);
        }
        buf.consume(buf.readable());
      }
    });
  });
  ASSERT_TRUE(silent_srv.start());

  abex::net::WsClientConfig cfg;
  cfg.url = "ws://127.0.0.1:" + std::to_string(silent_srv.port()) + "/ws";
  cfg.ping_interval_ms = 25;
  cfg.idle_timeout_ms = 90;
  cfg.auto_reconnect = false;
  abex::net::WsClient client(runtime.reactor(), cfg);

  std::atomic<bool> opened{false};
  std::atomic<bool> closed{false};
  std::atomic<std::uint16_t> close_code{0};
  client.set_on_open([&] { opened.store(true); });
  client.set_on_close([&](std::uint16_t code, std::string_view) {
    close_code.store(code);
    closed.store(true);
  });

  client.connect();
  ASSERT_TRUE(wait_until([&] { return opened.load(); }));
  ASSERT_TRUE(wait_until([&] { return closed.load(); }));
  EXPECT_TRUE(saw_ping_bytes.load());
  EXPECT_EQ(close_code.load(), 1001u);

  client.disconnect();
  silent_srv.stop();
}

}  // namespace
