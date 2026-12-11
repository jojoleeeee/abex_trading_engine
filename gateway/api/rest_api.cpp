#include "gateway/api/rest_api.h"

#include "common/decimal/fixed_decimal.h"

#include <glaze/glaze.hpp>

#include <utility>

namespace abex::api {
namespace {

abex::net::HttpServerConfig make_http_server_config(const RestApiConfig& cfg) {
  abex::net::HttpServerConfig http;
  http.bind_host = cfg.bind_host;
  http.port = cfg.port;
  http.backlog = cfg.backlog;
  http.reuse_addr = cfg.reuse_addr;
  http.tcp_nodelay = cfg.tcp_nodelay;
  http.tls_ctx = cfg.tls_ctx;
  http.max_head_bytes = cfg.max_head_bytes;
  http.max_body_bytes = cfg.max_body_bytes;
  http.head_timeout_ms = cfg.head_timeout_ms;
  http.max_conns = cfg.max_conns;
  return http;
}

template <typename T>
std::string to_json_string(const T& obj) {
  std::string out;
  (void)glz::write_json(obj, out);
  return out;
}

}  // namespace

ParseCommandOutcome<abex::SendOrderCmd> parse_send_order_json(
    std::string_view json_body) {
  ParseCommandOutcome<abex::SendOrderCmd> out;
  SendOrderRequest req;
  if (const auto ec = glz::read_json(req, json_body); ec) {
    out.error_message = "Invalid JSON payload: " +
                        glz::format_error(ec, std::string(json_body));
    return out;
  }

  if (req.clientOrderId.empty()) {
    out.error_message = "clientOrderId must not be empty";
    return out;
  }
  if (req.symbol.empty()) {
    out.error_message = "symbol must not be empty";
    return out;
  }

  const auto venue = abex::parse_venue(req.venue);
  if (!venue.has_value()) {
    out.error_message = "Unsupported venue '" + req.venue + "'";
    return out;
  }
  const auto side = abex::parse_side(req.side);
  if (!side.has_value()) {
    out.error_message = "Invalid side '" + req.side + "'";
    return out;
  }
  const auto type = abex::parse_order_type(req.type);
  if (!type.has_value()) {
    out.error_message = "Invalid order type '" + req.type + "'";
    return out;
  }

  abex::TimeInForce tif = abex::TimeInForce::GTC;
  if (req.timeInForce.has_value() && !req.timeInForce->empty()) {
    const auto parsed_tif = abex::parse_time_in_force(*req.timeInForce);
    if (!parsed_tif.has_value()) {
      out.error_message = "Invalid timeInForce '" + *req.timeInForce + "'";
      return out;
    }
    tif = *parsed_tif;
  }

  const auto qty = abex::Decimal::parse(req.quantity);
  if (!qty.has_value() || !qty->is_positive()) {
    out.error_message = "quantity must be a positive decimal string";
    return out;
  }

  std::optional<abex::Decimal> price;
  if (req.price.has_value() && !req.price->empty()) {
    const auto parsed_price = abex::Decimal::parse(*req.price);
    if (!parsed_price.has_value() || !parsed_price->is_positive()) {
      out.error_message = "price must be a positive decimal string";
      return out;
    }
    price = *parsed_price;
  }
  if (*type == abex::OrderType::LIMIT && !price.has_value()) {
    out.error_message = "LIMIT order requires a positive price";
    return out;
  }

  out.ok = true;
  out.code = abex::ErrorCode::OK;
  out.value.client_order_id = std::move(req.clientOrderId);
  out.value.venue = *venue;
  out.value.symbol = std::move(req.symbol);
  out.value.side = *side;
  out.value.type = *type;
  out.value.price = price;
  out.value.quantity = *qty;
  out.value.tif = tif;
  return out;
}

ParseCommandOutcome<abex::ModifyOrderCmd> parse_modify_order_json(
    std::string_view json_body) {
  ParseCommandOutcome<abex::ModifyOrderCmd> out;
  ModifyOrderRequest req;
  if (const auto ec = glz::read_json(req, json_body); ec) {
    out.error_message = "Invalid JSON payload: " +
                        glz::format_error(ec, std::string(json_body));
    return out;
  }
  if (req.clientOrderId.empty()) {
    out.error_message = "clientOrderId must not be empty";
    return out;
  }
  if (!req.price.has_value() && !req.quantity.has_value()) {
    out.error_message = "modify_order requires at least price or quantity";
    return out;
  }

  std::optional<abex::Decimal> new_price;
  if (req.price.has_value()) {
    const auto parsed = abex::Decimal::parse(*req.price);
    if (!parsed.has_value() || !parsed->is_positive()) {
      out.error_message = "price must be a positive decimal string";
      return out;
    }
    new_price = *parsed;
  }

  std::optional<abex::Decimal> new_qty;
  if (req.quantity.has_value()) {
    const auto parsed = abex::Decimal::parse(*req.quantity);
    if (!parsed.has_value() || !parsed->is_positive()) {
      out.error_message = "quantity must be a positive decimal string";
      return out;
    }
    new_qty = *parsed;
  }

  out.ok = true;
  out.code = abex::ErrorCode::OK;
  out.value.client_order_id = std::move(req.clientOrderId);
  out.value.new_price = new_price;
  out.value.new_quantity = new_qty;
  return out;
}

ParseCommandOutcome<abex::CancelOrderCmd> parse_cancel_order_json(
    std::string_view json_body) {
  ParseCommandOutcome<abex::CancelOrderCmd> out;
  CancelOrderRequest req;
  if (const auto ec = glz::read_json(req, json_body); ec) {
    out.error_message = "Invalid JSON payload: " +
                        glz::format_error(ec, std::string(json_body));
    return out;
  }
  if (req.clientOrderId.empty()) {
    out.error_message = "clientOrderId must not be empty";
    return out;
  }

  out.ok = true;
  out.code = abex::ErrorCode::OK;
  out.value.client_order_id = std::move(req.clientOrderId);
  return out;
}

abex::net::HttpResponse make_http_error_response(
    abex::ErrorCode code,
    std::string message,
    std::optional<abex::Venue> venue,
    std::optional<std::string> venue_error_code,
    std::optional<std::int64_t> retry_after_ms,
    std::optional<abex::OrderView> order) {
  ErrorResponse body;
  body.error.code = code;
  body.error.message = std::move(message);
  body.error.retryable = abex::is_retryable(code);
  if (venue.has_value()) {
    body.error.venue = std::string(abex::to_string(*venue));
  }
  body.error.venueErrorCode = std::move(venue_error_code);
  body.error.retryAfterMs = retry_after_ms;
  body.order = std::move(order);
  return abex::net::HttpResponse::json(abex::http_status(code),
                                       to_json_string(body));
}

abex::net::HttpResponse command_result_to_http_response(
    const abex::oms::CommandResult& res,
    std::optional<abex::Venue> fallback_venue) {
  if (res.ok && res.order.has_value()) {
    OrderCommandResponse ok_body{
        .order = *res.order,
        .idempotentReplay = res.idempotent_replay,
    };
    return abex::net::HttpResponse::json(200, to_json_string(ok_body));
  }

  std::optional<abex::Venue> err_venue = fallback_venue;
  if (res.order.has_value()) {
    err_venue = res.order->venue;
  }
  return make_http_error_response(res.code, res.message, err_venue,
                                  res.venue_error_code, res.retry_after_ms,
                                  res.order);
}

VenueHealthView to_venue_health_view(const abex::VenueHealthSnapshot& snap) {
  VenueHealthView view;
  view.venue = snap.venue;
  view.oeConnected = snap.oe_connected;
  view.exchangeWsConnected = snap.exchange_ws_connected;
  view.authenticated = snap.authenticated;
  view.ready = snap.ready;
  view.clockOffsetMs = snap.clock_offset_ms;
  view.lastHeartbeatMs = snap.last_heartbeat_ms;
  view.activeOeInstanceId = snap.active_oe_instance_id;
  view.rateLimitUsedPct = snap.rate_limit_used_pct;
  view.rateLimitCooldownUntilMs = snap.rate_limit_cooldown_until_ms;
  view.detail = snap.detail;
  return view;
}

// =============================================================================
// RestApi
// =============================================================================

RestApi::RestApi(abex::net::Reactor& control_reactor,
                 RestApiConfig config,
                 RestApiDeps deps)
    : deps_(std::move(deps)),
      server_(control_reactor, make_http_server_config(config)) {
  register_routes();
}

RestApi::~RestApi() {
  if (alive_token_) {
    *alive_token_ = false;
  }
  stop();
}

bool RestApi::start(std::string* err) { return server_.start(err); }

void RestApi::stop() { server_.stop(); }

void RestApi::register_routes() {
  server_.post("/send_order",
               [this](abex::net::HttpRequest req, abex::net::HttpRespondFn cb) {
                 handle_send_order(std::move(req), std::move(cb));
               });
  server_.post("/modify_order",
               [this](abex::net::HttpRequest req, abex::net::HttpRespondFn cb) {
                 handle_modify_order(std::move(req), std::move(cb));
               });
  server_.post("/cancel_order",
               [this](abex::net::HttpRequest req, abex::net::HttpRespondFn cb) {
                 handle_cancel_order(std::move(req), std::move(cb));
               });
  server_.get("/order",
              [this](abex::net::HttpRequest req, abex::net::HttpRespondFn cb) {
                handle_get_order(std::move(req), std::move(cb));
              });
  server_.get("/live_orders",
              [this](abex::net::HttpRequest req, abex::net::HttpRespondFn cb) {
                handle_get_live_orders(std::move(req), std::move(cb));
              });
  server_.get("/health",
              [this](abex::net::HttpRequest req, abex::net::HttpRespondFn cb) {
                handle_get_health(std::move(req), std::move(cb));
              });
  server_.post("/admin/reload_risk",
               [this](abex::net::HttpRequest req, abex::net::HttpRespondFn cb) {
                 handle_reload_risk(std::move(req), std::move(cb));
               });
}

void RestApi::dispatch_core(std::function<void()> fn) {
  if (deps_.dispatch_to_core) {
    deps_.dispatch_to_core(std::move(fn));
  } else if (fn) {
    fn();
  }
}

void RestApi::handle_send_order(abex::net::HttpRequest req,
                                abex::net::HttpRespondFn respond) {
  const auto parsed = parse_send_order_json(req.body);
  if (!parsed.ok) {
    respond(make_http_error_response(parsed.code, parsed.error_message));
    return;
  }

  std::shared_ptr<bool> alive = alive_token_;
  dispatch_core([this, alive, cmd = parsed.value,
                 respond = std::move(respond)]() mutable {
    if (!*alive || deps_.oms == nullptr) {
      respond(make_http_error_response(abex::ErrorCode::VENUE_NOT_READY,
                                       "Gateway OMS is unavailable",
                                       cmd.venue));
      return;
    }
    const abex::oms::CommandResult res = deps_.oms->handle_send_order(cmd);
    respond(command_result_to_http_response(res, cmd.venue));
  });
}

void RestApi::handle_modify_order(abex::net::HttpRequest req,
                                  abex::net::HttpRespondFn respond) {
  const auto parsed = parse_modify_order_json(req.body);
  if (!parsed.ok) {
    respond(make_http_error_response(parsed.code, parsed.error_message));
    return;
  }

  std::shared_ptr<bool> alive = alive_token_;
  dispatch_core([this, alive, cmd = parsed.value,
                 respond = std::move(respond)]() mutable {
    if (!*alive || deps_.oms == nullptr) {
      respond(make_http_error_response(abex::ErrorCode::VENUE_NOT_READY,
                                       "Gateway OMS is unavailable"));
      return;
    }
    const abex::oms::CommandResult res = deps_.oms->handle_modify_order(cmd);
    respond(command_result_to_http_response(res));
  });
}

void RestApi::handle_cancel_order(abex::net::HttpRequest req,
                                  abex::net::HttpRespondFn respond) {
  const auto parsed = parse_cancel_order_json(req.body);
  if (!parsed.ok) {
    respond(make_http_error_response(parsed.code, parsed.error_message));
    return;
  }

  std::shared_ptr<bool> alive = alive_token_;
  dispatch_core([this, alive, cmd = parsed.value,
                 respond = std::move(respond)]() mutable {
    if (!*alive || deps_.oms == nullptr) {
      respond(make_http_error_response(abex::ErrorCode::VENUE_NOT_READY,
                                       "Gateway OMS is unavailable"));
      return;
    }
    const abex::oms::CommandResult res = deps_.oms->handle_cancel_order(cmd);
    respond(command_result_to_http_response(res));
  });
}

void RestApi::handle_get_order(abex::net::HttpRequest req,
                               abex::net::HttpRespondFn respond) {
  std::string cid;
  if (const auto q = req.query_param("clientOrderId"); q.has_value()) {
    cid.assign(*q);
  } else if (!req.body.empty()) {
    GetOrderBodyRequest body;
    if (const auto ec = glz::read_json(body, req.body); ec) {
      respond(make_http_error_response(
          abex::ErrorCode::VALIDATION_ERROR,
          "Invalid JSON payload: " + glz::format_error(ec, req.body)));
      return;
    }
    cid = std::move(body.clientOrderId);
  }

  if (cid.empty()) {
    respond(make_http_error_response(
        abex::ErrorCode::VALIDATION_ERROR,
        "GET /order requires clientOrderId query parameter or JSON field"));
    return;
  }

  std::shared_ptr<bool> alive = alive_token_;
  dispatch_core([this, alive, cid = std::move(cid),
                 respond = std::move(respond)]() mutable {
    if (!*alive || deps_.oms == nullptr) {
      respond(make_http_error_response(abex::ErrorCode::VENUE_NOT_READY,
                                       "Gateway OMS is unavailable"));
      return;
    }
    const auto view = deps_.oms->get_order(cid);
    if (!view.has_value()) {
      respond(make_http_error_response(
          abex::ErrorCode::ORDER_NOT_FOUND,
          "Order '" + cid + "' not found"));
      return;
    }
    GetOrderResponse ok_body{.order = *view};
    respond(abex::net::HttpResponse::json(200, to_json_string(ok_body)));
  });
}

void RestApi::handle_get_live_orders(abex::net::HttpRequest req,
                                     abex::net::HttpRespondFn respond) {
  std::optional<std::string> venue_str;
  std::optional<std::string> symbol_str;

  if (const auto qv = req.query_param("venue"); qv.has_value() && !qv->empty()) {
    venue_str = std::string(*qv);
  }
  if (const auto qs = req.query_param("symbol");
      qs.has_value() && !qs->empty()) {
    symbol_str = std::string(*qs);
  }

  if (!venue_str.has_value() && !symbol_str.has_value() && !req.body.empty()) {
    LiveOrdersFilterBody filter;
    if (const auto ec = glz::read_json(filter, req.body); ec) {
      respond(make_http_error_response(
          abex::ErrorCode::VALIDATION_ERROR,
          "Invalid JSON payload: " + glz::format_error(ec, req.body)));
      return;
    }
    if (filter.venue.has_value() && !filter.venue->empty()) {
      venue_str = *filter.venue;
    }
    if (filter.symbol.has_value() && !filter.symbol->empty()) {
      symbol_str = *filter.symbol;
    }
  }

  std::optional<abex::Venue> venue_filter;
  if (venue_str.has_value()) {
    venue_filter = abex::parse_venue(*venue_str);
    if (!venue_filter.has_value()) {
      respond(make_http_error_response(
          abex::ErrorCode::VALIDATION_ERROR,
          "Unsupported venue filter '" + *venue_str + "'"));
      return;
    }
  }

  std::shared_ptr<bool> alive = alive_token_;
  dispatch_core([this, alive, venue_filter,
                 symbol_str = std::move(symbol_str),
                 respond = std::move(respond)]() mutable {
    if (!*alive || deps_.oms == nullptr) {
      respond(make_http_error_response(abex::ErrorCode::VENUE_NOT_READY,
                                       "Gateway OMS is unavailable"));
      return;
    }
    std::optional<std::string_view> sym_view;
    if (symbol_str.has_value()) {
      sym_view = std::string_view(*symbol_str);
    }
    LiveOrdersResponse resp_body;
    resp_body.orders = deps_.oms->get_live_orders(venue_filter, sym_view);
    respond(abex::net::HttpResponse::json(200, to_json_string(resp_body)));
  });
}

void RestApi::handle_get_health(abex::net::HttpRequest /*req*/,
                                abex::net::HttpRespondFn respond) {
  std::shared_ptr<bool> alive = alive_token_;
  dispatch_core([this, alive, respond = std::move(respond)]() mutable {
    if (!*alive) {
      respond(make_http_error_response(abex::ErrorCode::VENUE_NOT_READY,
                                       "Gateway shutting down"));
      return;
    }
    HealthResponse health;
    health.riskConfigVersion =
        deps_.risk_config_version ? deps_.risk_config_version() : 0;

    bool all_ready = true;
    for (const abex::Venue v : deps_.configured_venues) {
      abex::VenueHealthSnapshot snap;
      if (deps_.venue_health) {
        snap = deps_.venue_health(v);
      } else {
        snap.venue = v;
      }
      const bool oms_ready =
          (deps_.oms == nullptr) || deps_.oms->is_venue_ready(v);
      if (!oms_ready) {
        snap.ready = false;
      }
      if (!snap.oe_connected || !snap.authenticated || !snap.ready) {
        all_ready = false;
      }
      health.venues.push_back(to_venue_health_view(snap));
    }

    health.ready = all_ready;
    health.status = all_ready ? "READY" : "DEGRADED";
    respond(abex::net::HttpResponse::json(200, to_json_string(health)));
  });
}

void RestApi::handle_reload_risk(abex::net::HttpRequest /*req*/,
                                 abex::net::HttpRespondFn respond) {
  if (!deps_.reload_risk) {
    respond(make_http_error_response(abex::ErrorCode::VALIDATION_ERROR,
                                     "Risk reload handler is not configured"));
    return;
  }

  const abex::config::ReloadResult res = deps_.reload_risk();
  const std::uint64_t version =
      deps_.risk_config_version ? deps_.risk_config_version() : 0;

  if (res.status == abex::config::ReloadStatus::Failed) {
    ReloadRiskErrorResponse err_body;
    err_body.error.code = abex::ErrorCode::VALIDATION_ERROR;
    err_body.error.message = res.error;
    err_body.error.retryable = false;
    err_body.riskConfigVersion = version;
    respond(abex::net::HttpResponse::json(400, to_json_string(err_body)));
    return;
  }

  ReloadRiskResponse ok_body{
      .status = (res.status == abex::config::ReloadStatus::Reloaded)
                    ? "RELOADED"
                    : "UNCHANGED",
      .riskConfigVersion = version,
  };
  respond(abex::net::HttpResponse::json(200, to_json_string(ok_body)));
}

}  // namespace abex::api
