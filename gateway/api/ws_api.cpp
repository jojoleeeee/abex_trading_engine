#include "gateway/api/ws_api.h"

#include "common/decimal/fixed_decimal.h"
#include "common/time/clock.h"

#include <glaze/glaze.hpp>

#include <utility>

namespace abex::api {
namespace {

abex::net::WsServerConfig make_ws_server_config(const WsApiConfig& cfg) {
  abex::net::WsServerConfig ws;
  ws.bind_host = cfg.bind_host;
  ws.port = cfg.port;
  ws.backlog = cfg.backlog;
  ws.reuse_addr = cfg.reuse_addr;
  ws.tcp_nodelay = cfg.tcp_nodelay;
  ws.tls_ctx = cfg.tls_ctx;
  ws.allowed_path = cfg.path;
  ws.max_head_bytes = cfg.max_head_bytes;
  ws.max_message_bytes = cfg.max_message_bytes;
  ws.max_outbound_queue = cfg.max_outbound_queue;
  ws.tcp_write_high_water_bytes = cfg.tcp_write_high_water_bytes;
  ws.ping_interval_ms = cfg.ping_interval_ms;
  ws.idle_timeout_ms = cfg.idle_timeout_ms;
  ws.max_conns = cfg.max_conns;
  return ws;
}

template <typename T>
std::string to_json_string(const T& obj) {
  std::string out;
  (void)glz::write_json(obj, out);
  return out;
}

WsOpKind classify_op(std::string_view name) noexcept {
  if (name == "ping") return WsOpKind::Ping;
  if (name == "send_order") return WsOpKind::SendOrder;
  if (name == "modify_order") return WsOpKind::ModifyOrder;
  if (name == "cancel_order") return WsOpKind::CancelOrder;
  if (name == "get_order") return WsOpKind::GetOrder;
  if (name == "get_live_orders") return WsOpKind::GetLiveOrders;
  return WsOpKind::Unknown;
}

bool validate_send_request(SendOrderRequest& req,
                           abex::SendOrderCmd& out,
                           std::string& err) {
  if (req.clientOrderId.empty()) {
    err = "clientOrderId must not be empty";
    return false;
  }
  if (req.symbol.empty()) {
    err = "symbol must not be empty";
    return false;
  }
  const auto venue = abex::parse_venue(req.venue);
  if (!venue.has_value()) {
    err = "Unsupported venue '" + req.venue + "'";
    return false;
  }
  const auto side = abex::parse_side(req.side);
  if (!side.has_value()) {
    err = "Invalid side '" + req.side + "'";
    return false;
  }
  const auto type = abex::parse_order_type(req.type);
  if (!type.has_value()) {
    err = "Invalid order type '" + req.type + "'";
    return false;
  }
  abex::TimeInForce tif = abex::TimeInForce::GTC;
  if (req.timeInForce.has_value() && !req.timeInForce->empty()) {
    const auto parsed_tif = abex::parse_time_in_force(*req.timeInForce);
    if (!parsed_tif.has_value()) {
      err = "Invalid timeInForce '" + *req.timeInForce + "'";
      return false;
    }
    tif = *parsed_tif;
  }
  const auto qty = abex::Decimal::parse(req.quantity);
  if (!qty.has_value() || !qty->is_positive()) {
    err = "quantity must be a positive decimal string";
    return false;
  }
  std::optional<abex::Decimal> price;
  if (req.price.has_value() && !req.price->empty()) {
    const auto parsed_price = abex::Decimal::parse(*req.price);
    if (!parsed_price.has_value() || !parsed_price->is_positive()) {
      err = "price must be a positive decimal string";
      return false;
    }
    price = *parsed_price;
  }
  if (*type == abex::OrderType::LIMIT && !price.has_value()) {
    err = "LIMIT order requires a positive price";
    return false;
  }

  out.client_order_id = std::move(req.clientOrderId);
  out.venue = *venue;
  out.symbol = std::move(req.symbol);
  out.side = *side;
  out.type = *type;
  out.price = price;
  out.quantity = *qty;
  out.tif = tif;
  return true;
}

}  // namespace

ParsedWsCommand parse_ws_command_json(std::string_view json_text) {
  ParsedWsCommand out;

  WsCommandEnvelope env;
  if (const auto ec =
          glz::read<glz::opts{.error_on_unknown_keys = false}>(env, json_text);
      ec) {
    out.error_message = "Invalid WS JSON command: " +
                        glz::format_error(ec, std::string(json_text));
    return out;
  }
  out.req_id = env.reqId;

  const bool has_op = env.op.has_value() && !env.op->empty();
  const std::string_view op_str =
      has_op ? std::string_view(*env.op)
             : (env.type.has_value() ? std::string_view(*env.type)
                                     : std::string_view{});
  out.op = classify_op(op_str);
  if (out.op == WsOpKind::Unknown) {
    out.error_message =
        "Unsupported WS operation '" + std::string(op_str) + "'";
    return out;
  }

  if (out.op == WsOpKind::Ping) {
    out.ok = true;
    return out;
  }

  const bool has_params = env.params.has_value() &&
                          !env.params->str.empty() &&
                          env.params->str != "null";
  const std::string_view body_sv =
      has_params ? std::string_view(env.params->str) : json_text;

  switch (out.op) {
    case WsOpKind::SendOrder: {
      if (has_params) {
        const auto p = parse_send_order_json(body_sv);
        if (!p.ok) {
          out.error_message = p.error_message;
          return out;
        }
        out.send_cmd = p.value;
      } else {
        SendOrderRequest req;
        if (const auto ec =
                glz::read<glz::opts{.error_on_unknown_keys = false}>(req,
                                                                     body_sv);
            ec) {
          out.error_message = "Invalid send_order payload: " +
                              glz::format_error(ec, std::string(body_sv));
          return out;
        }
        if (!has_op && env.orderType.has_value() && !env.orderType->empty()) {
          req.type = *env.orderType;
        }
        if (!validate_send_request(req, out.send_cmd, out.error_message)) {
          return out;
        }
      }
      out.ok = true;
      return out;
    }

    case WsOpKind::ModifyOrder: {
      if (has_params) {
        const auto p = parse_modify_order_json(body_sv);
        if (!p.ok) {
          out.error_message = p.error_message;
          return out;
        }
        out.modify_cmd = p.value;
      } else {
        ModifyOrderRequest req;
        if (const auto ec =
                glz::read<glz::opts{.error_on_unknown_keys = false}>(req,
                                                                     body_sv);
            ec) {
          out.error_message = "Invalid modify_order payload: " +
                              glz::format_error(ec, std::string(body_sv));
          return out;
        }
        std::string tmp_json;
        (void)glz::write_json(req, tmp_json);
        const auto p = parse_modify_order_json(tmp_json);
        if (!p.ok) {
          out.error_message = p.error_message;
          return out;
        }
        out.modify_cmd = p.value;
      }
      out.ok = true;
      return out;
    }

    case WsOpKind::CancelOrder: {
      CancelOrderRequest req;
      if (const auto ec =
              glz::read<glz::opts{.error_on_unknown_keys = false}>(req,
                                                                   body_sv);
          ec) {
        out.error_message = "Invalid cancel_order payload: " +
                            glz::format_error(ec, std::string(body_sv));
        return out;
      }
      if (req.clientOrderId.empty()) {
        out.error_message = "clientOrderId must not be empty";
        return out;
      }
      out.cancel_cmd.client_order_id = std::move(req.clientOrderId);
      out.ok = true;
      return out;
    }

    case WsOpKind::GetOrder: {
      GetOrderBodyRequest req;
      if (const auto ec =
              glz::read<glz::opts{.error_on_unknown_keys = false}>(req,
                                                                   body_sv);
          ec) {
        out.error_message = "Invalid get_order payload: " +
                            glz::format_error(ec, std::string(body_sv));
        return out;
      }
      if (req.clientOrderId.empty()) {
        out.error_message = "clientOrderId must not be empty";
        return out;
      }
      out.get_order_cid = std::move(req.clientOrderId);
      out.ok = true;
      return out;
    }

    case WsOpKind::GetLiveOrders: {
      LiveOrdersFilterBody filter;
      if (const auto ec =
              glz::read<glz::opts{.error_on_unknown_keys = false}>(filter,
                                                                   body_sv);
          ec) {
        out.error_message = "Invalid get_live_orders payload: " +
                            glz::format_error(ec, std::string(body_sv));
        return out;
      }
      if (filter.venue.has_value() && !filter.venue->empty()) {
        const auto parsed_v = abex::parse_venue(*filter.venue);
        if (!parsed_v.has_value()) {
          out.error_message = "Unsupported venue '" + *filter.venue + "'";
          return out;
        }
        out.filter_venue = *parsed_v;
      }
      if (filter.symbol.has_value() && !filter.symbol->empty()) {
        out.filter_symbol = std::move(*filter.symbol);
      }
      out.ok = true;
      return out;
    }

    case WsOpKind::Unknown:
    case WsOpKind::Ping:
      return out;
  }
  return out;
}

WsCmdAckMessage command_result_to_ws_ack(
    const abex::oms::CommandResult& res,
    std::optional<std::string> req_id,
    std::optional<abex::Venue> fallback_venue) {
  WsCmdAckMessage ack;
  ack.type = "CMD_ACK";
  ack.reqId = std::move(req_id);
  ack.ok = res.ok;
  ack.status = abex::http_status(res.code);
  ack.code = res.code;
  ack.idempotentReplay = res.idempotent_replay;
  ack.order = res.order;

  if (!res.ok) {
    abex::GatewayError gerr;
    gerr.code = res.code;
    gerr.message = res.message;
    gerr.retryable = abex::is_retryable(res.code);
    if (res.order.has_value()) {
      gerr.venue = std::string(abex::to_string(res.order->venue));
    } else if (fallback_venue.has_value()) {
      gerr.venue = std::string(abex::to_string(*fallback_venue));
    }
    gerr.venueErrorCode = res.venue_error_code;
    gerr.retryAfterMs = res.retry_after_ms;
    ack.error = std::move(gerr);
  }
  return ack;
}

// =============================================================================
// WsApi
// =============================================================================

WsApi::WsApi(abex::net::Reactor& control_reactor,
             WsApiConfig config,
             WsApiDeps deps)
    : control_reactor_(control_reactor),
      deps_(std::move(deps)),
      clock_ms_(deps_.clock_ms ? deps_.clock_ms
                               : std::function<std::int64_t()>(&abex::realtime_ms)),
      server_(control_reactor, make_ws_server_config(config)) {
  server_.set_on_connect(
      [this](const std::shared_ptr<abex::net::WsServerSession>& session,
             const abex::net::WsUpgradeRequest& req) {
        on_connect(session, req);
      });
  server_.set_on_message(
      [this](const std::shared_ptr<abex::net::WsServerSession>& session,
             std::uint8_t opcode, std::string_view payload) {
        on_message(session, opcode, payload);
      });
  server_.set_on_disconnect(
      [this](const std::shared_ptr<abex::net::WsServerSession>& session,
             std::uint16_t code, std::string_view reason) {
        on_disconnect(session, code, reason);
      });
}

WsApi::~WsApi() {
  if (alive_token_) {
    *alive_token_ = false;
  }
  stop();
}

bool WsApi::start(std::string* err) { return server_.start(err); }

void WsApi::stop() {
  server_.stop();
  if (control_reactor_.is_in_reactor_thread() || !control_reactor_.is_running()) {
    sessions_.clear();
  }
}

std::int64_t WsApi::now_ms() const { return clock_ms_(); }

void WsApi::dispatch_core(std::function<void()> fn) {
  if (deps_.dispatch_to_core) {
    deps_.dispatch_to_core(std::move(fn));
  } else if (fn) {
    fn();
  }
}

void WsApi::on_connect(
    const std::shared_ptr<abex::net::WsServerSession>& session,
    const abex::net::WsUpgradeRequest& req) {
  SessionEntry entry;
  entry.session = session;
  if (const auto qv = req.query_param("venue"); qv.has_value() && !qv->empty()) {
    entry.filter_venue = abex::parse_venue(*qv);
  }
  if (const auto qs = req.query_param("symbol");
      qs.has_value() && !qs->empty()) {
    entry.filter_symbol = std::string(*qs);
  }
  if (const auto qsnap = req.query_param("snapshot"); qsnap.has_value()) {
    entry.send_snapshot = (*qsnap != "false" && *qsnap != "0");
  }

  sessions_.insert_or_assign(session->id(), entry);

  if (!entry.send_snapshot) {
    return;
  }

  std::shared_ptr<bool> alive = alive_token_;
  const std::optional<abex::Venue> filter_v = entry.filter_venue;
  const std::optional<std::string> filter_s = entry.filter_symbol;
  dispatch_core([this, alive, session, filter_v, filter_s]() {
    if (!*alive || !session->is_open()) {
      return;
    }
    WsSnapshotMessage snap;
    snap.seq = outbound_seq_.fetch_add(1, std::memory_order_acq_rel) + 1;
    snap.ts = abex::format_iso8601_utc(now_ms());
    if (deps_.oms != nullptr) {
      std::optional<std::string_view> sym_view;
      if (filter_s.has_value()) {
        sym_view = std::string_view(*filter_s);
      }
      snap.orders = deps_.oms->get_live_orders(filter_v, sym_view);
    }
    (void)session->send_text(to_json_string(snap));
  });
}

void WsApi::on_disconnect(
    const std::shared_ptr<abex::net::WsServerSession>& session,
    std::uint16_t /*code*/,
    std::string_view /*reason*/) {
  if (session) {
    sessions_.erase(session->id());
  }
}

void WsApi::on_message(
    const std::shared_ptr<abex::net::WsServerSession>& session,
    std::uint8_t opcode,
    std::string_view payload) {
  if (!session || !session->is_open()) {
    return;
  }
  if (opcode != abex::net::WsAssembler::kOpcodeText &&
      opcode != abex::net::WsAssembler::kOpcodeBinary) {
    return;
  }

  const ParsedWsCommand parsed = parse_ws_command_json(payload);
  if (!parsed.ok) {
    WsCmdAckMessage ack;
    ack.type = "CMD_ACK";
    ack.reqId = parsed.req_id;
    ack.ok = false;
    ack.status = 400;
    ack.code = abex::ErrorCode::VALIDATION_ERROR;
    ack.error = abex::GatewayError{
        .code = abex::ErrorCode::VALIDATION_ERROR,
        .message = parsed.error_message,
        .retryable = false,
    };
    (void)session->send_text(to_json_string(ack));
    return;
  }

  if (parsed.op == WsOpKind::Ping) {
    WsPongMessage pong{
        .type = "PONG",
        .reqId = parsed.req_id,
    };
    (void)session->send_text(to_json_string(pong));
    return;
  }

  std::shared_ptr<bool> alive = alive_token_;
  dispatch_core([this, alive, session, parsed]() {
    if (!*alive || !session->is_open()) {
      return;
    }
    if (deps_.oms == nullptr) {
      WsCmdAckMessage ack;
      ack.type = "CMD_ACK";
      ack.reqId = parsed.req_id;
      ack.ok = false;
      ack.status = 503;
      ack.code = abex::ErrorCode::VENUE_NOT_READY;
      ack.error = abex::GatewayError{
          .code = abex::ErrorCode::VENUE_NOT_READY,
          .message = "Gateway OMS is unavailable",
          .retryable = true,
      };
      (void)session->send_text(to_json_string(ack));
      return;
    }

    WsCmdAckMessage ack;
    switch (parsed.op) {
      case WsOpKind::SendOrder: {
        const auto res = deps_.oms->handle_send_order(parsed.send_cmd);
        ack = command_result_to_ws_ack(res, parsed.req_id,
                                       parsed.send_cmd.venue);
        break;
      }
      case WsOpKind::ModifyOrder: {
        const auto res = deps_.oms->handle_modify_order(parsed.modify_cmd);
        ack = command_result_to_ws_ack(res, parsed.req_id);
        break;
      }
      case WsOpKind::CancelOrder: {
        const auto res = deps_.oms->handle_cancel_order(parsed.cancel_cmd);
        ack = command_result_to_ws_ack(res, parsed.req_id);
        break;
      }
      case WsOpKind::GetOrder: {
        const auto view = deps_.oms->get_order(parsed.get_order_cid);
        ack.type = "CMD_ACK";
        ack.reqId = parsed.req_id;
        if (view.has_value()) {
          ack.ok = true;
          ack.status = 200;
          ack.code = abex::ErrorCode::OK;
          ack.order = *view;
        } else {
          ack.ok = false;
          ack.status = 404;
          ack.code = abex::ErrorCode::ORDER_NOT_FOUND;
          ack.error = abex::GatewayError{
              .code = abex::ErrorCode::ORDER_NOT_FOUND,
              .message = "Order '" + parsed.get_order_cid + "' not found",
              .retryable = false,
          };
        }
        break;
      }
      case WsOpKind::GetLiveOrders: {
        std::optional<std::string_view> sym_view;
        if (parsed.filter_symbol.has_value()) {
          sym_view = std::string_view(*parsed.filter_symbol);
        }
        ack.type = "CMD_ACK";
        ack.reqId = parsed.req_id;
        ack.ok = true;
        ack.status = 200;
        ack.code = abex::ErrorCode::OK;
        ack.orders =
            deps_.oms->get_live_orders(parsed.filter_venue, sym_view);
        break;
      }
      case WsOpKind::Ping:
      case WsOpKind::Unknown:
        return;
    }

    (void)session->send_text(to_json_string(ack));
  });
}

void WsApi::broadcast_order_update(const abex::OrderView& order) {
  WsOrderUpdateMessage msg;
  msg.seq = outbound_seq_.fetch_add(1, std::memory_order_acq_rel) + 1;
  msg.ts = abex::format_iso8601_utc(now_ms());
  msg.order = order;
  std::string payload = to_json_string(msg);

  std::shared_ptr<bool> alive = alive_token_;
  auto deliver = [this, alive, venue = order.venue, symbol = order.symbol,
                  payload = std::move(payload)]() {
    if (!*alive) {
      return;
    }
    // Collect targets first so backpressure close callbacks cannot invalidate
    // iteration over `sessions_`.
    std::vector<std::shared_ptr<abex::net::WsServerSession>> targets;
    targets.reserve(sessions_.size());
    for (const auto& [sid, entry] : sessions_) {
      (void)sid;
      if (!entry.session || !entry.session->is_open()) {
        continue;
      }
      if (entry.filter_venue.has_value() && *entry.filter_venue != venue) {
        continue;
      }
      if (entry.filter_symbol.has_value() && *entry.filter_symbol != symbol) {
        continue;
      }
      targets.push_back(entry.session);
    }
    for (const auto& s : targets) {
      (void)s->send_text(payload);
    }
  };

  if (control_reactor_.is_in_reactor_thread() || !control_reactor_.is_running()) {
    deliver();
  } else {
    control_reactor_.post(std::move(deliver));
  }
}

}  // namespace abex::api
