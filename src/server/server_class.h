#pragma once
#include <asio.hpp>
#include <asio/ssl.hpp>
#include <array>
#include <vector>
#include <memory>
#include <mutex>
#include <algorithm>
#include <atomic>
#include <cstdint>
#include <string>
#include <string_view>
#include "logger/logger.h"

using asio::ip::tcp;

struct Packet {
    uint32_t type;
    uint32_t value;
};

struct link_par {
    std::shared_ptr<tcp::socket> data_socket;
    std::shared_ptr<tcp::socket> client_socket;
    uint64_t pair_id = 0;
    // Ensures only one teardown path closes the sockets for this pair.
    std::shared_ptr<std::atomic<bool>> closing = std::make_shared<std::atomic<bool>>(false);
};

class Client;

// Owns one control-channel session against Obelisk.
struct Session : public std::enable_shared_from_this<Session> {
    explicit Session(asio::io_context& io_ctx) : io(io_ctx) {}

    asio::io_context& io;
    std::shared_ptr<Client> client;
    std::shared_ptr<asio::ssl::stream<tcp::socket>> control;
    std::atomic<bool> tearing_down{false};

    void teardown(std::string_view reason);
};

class Client : public std::enable_shared_from_this<Client> {
public:
    Client(const uint32_t id,
        const std::string& server_ip,
        const std::string& local_ip,
        uint16_t local_port,
        uint16_t data_port,
        asio::io_context& io);

    friend class ClientTest;
    friend class ObeliskIntegrationTest;

    void connectToServer(uint32_t otp);

    void remove_pair(uint64_t pair_id);
    void remove_all_pairs();
    uint16_t get_pool_size();

    uint64_t allocate_pair_id_for_test();
    void add_pair_for_test(const link_par& pair);

protected:
    void splice_loop(std::shared_ptr<tcp::socket> in_sock,
        std::shared_ptr<tcp::socket> out_sock,
        uint64_t pair_id);

    void start_splice(const link_par& pair);

private:
    uint64_t make_pair_id();
    static void close_socket(const std::shared_ptr<tcp::socket>& sock);

    uint32_t id_;
    std::string server_ip_;
    std::string local_ip_;
    uint16_t local_port_;
    uint16_t data_port_;
    asio::io_context& io_;

    std::vector<link_par> link_pool_;
    std::mutex link_pool_mutex_;
    std::atomic<uint64_t> next_pair_id_;
    static constexpr std::size_t BuffSize = 64 * 1024;
};

void create_client(std::shared_ptr<Session> session,
    uint32_t data_port,
    uint32_t client_port,
    const Config& config);

void async_receive_command(std::shared_ptr<Session> session);

void connect_to_obelisk_server(std::shared_ptr<Session> session, Config config);
