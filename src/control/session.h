#pragma once

#include "config/config.h"
#include "data/tunnel_client.h"

#include <asio.hpp>
#include <asio/ssl.hpp>

#include <atomic>
#include <memory>
#include <string_view>

// Owns one TLS control-channel session against Obelisk.
struct Session : public std::enable_shared_from_this<Session> {
    explicit Session(asio::io_context& io_ctx) : io(io_ctx) {}

    asio::io_context& io;
    std::shared_ptr<TunnelClient> client;
    std::shared_ptr<asio::ssl::stream<tcp::socket>> control;
    std::atomic<bool> tearing_down{false};

    void teardown(std::string_view reason);
};

void create_client(std::shared_ptr<Session> session,
    uint32_t data_port,
    uint32_t client_port,
    const Config& config);

void async_receive_command(std::shared_ptr<Session> session);

void connect_to_obelisk_server(std::shared_ptr<Session> session, Config config);
