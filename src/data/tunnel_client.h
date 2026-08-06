#pragma once

#include "protocol/packet.h"

#include <asio.hpp>

#include <array>
#include <atomic>
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

using asio::ip::tcp;

struct TunnelPair {
    std::shared_ptr<tcp::socket> data_socket;
    std::shared_ptr<tcp::socket> client_socket;
    uint64_t pair_id = 0;
    // Ensures only one teardown path closes the sockets for this pair.
    std::shared_ptr<std::atomic<bool>> closing = std::make_shared<std::atomic<bool>>(false);
};

// Forwards traffic between an Obelisk data socket and the local service.
class TunnelClient : public std::enable_shared_from_this<TunnelClient> {
public:
    TunnelClient(uint32_t id,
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
    void add_pair_for_test(const TunnelPair& pair);

protected:
    void splice_loop(std::shared_ptr<tcp::socket> in_sock,
        std::shared_ptr<tcp::socket> out_sock,
        uint64_t pair_id);

    void start_splice(const TunnelPair& pair);

private:
    uint64_t make_pair_id();
    static void close_socket(const std::shared_ptr<tcp::socket>& sock);

    uint32_t id_;
    std::string server_ip_;
    std::string local_ip_;
    uint16_t local_port_;
    uint16_t data_port_;
    asio::io_context& io_;

    std::vector<TunnelPair> link_pool_;
    std::mutex link_pool_mutex_;
    std::atomic<uint64_t> next_pair_id_;
    static constexpr std::size_t BuffSize = 64 * 1024;
};

// Compatibility aliases used by existing tests.
using Client = TunnelClient;
using link_par = TunnelPair;
