#include "net/net_runtime.h"

#include <latch>

namespace abex::net {

NetRuntime::~NetRuntime() { stop(); }

void NetRuntime::start() {
  if (started_.exchange(true, std::memory_order_acq_rel)) {
    return;
  }

  std::latch loop_ready(1);
  reactor_.post([&loop_ready] { loop_ready.count_down(); });
  thread_ = std::thread([this] { reactor_.run(); });
  loop_ready.wait();
}

void NetRuntime::stop() {
  if (!started_.exchange(false, std::memory_order_acq_rel)) {
    return;
  }
  reactor_.stop();
  if (thread_.joinable()) {
    thread_.join();
  }
}

bool NetRuntime::is_running() const noexcept {
  return started_.load(std::memory_order_acquire) && reactor_.is_running();
}

}  // namespace abex::net
