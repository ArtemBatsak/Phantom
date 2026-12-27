#include "data/tunnel_client.h"

#include "logging/logging.h"

#include <algorithm>
#include <functional>

TunnelClient::TunnelClient(uint32_t id,
    const std::string& server_ip,
    const std::string& local_ip,
    uint16_t local_port,
    uint16_t data_port,
    asio::io_context& io)
    : id_(id)
    , server_ip_(server_ip)
    , local_ip_(local_ip)
    , local_port_(local_port)
    , data_port_(data_port)
    , io_(io)
    , next_pair_id_(1)
{
}

void TunnelClient::close_socket(const std::shared_ptr<tcp::socket>& sock)
{
    if (!sock) {
        return;
    }

    asio::error_code ec;
    sock->cancel(ec);
    if (sock->is_open()) {
        sock->shutdown(tcp::socket::shutdown_both, ec);
        sock->close(ec);
    }
}

void TunnelClient::connectToServer(uint32_t otp)
{
    auto self = shared_from_this();
    auto data_sock = std::make_shared<tcp::socket>(io_);

    tcp::resolver resolver(io_);
    asio::error_code resolve_ec;
    auto endpoints = resolver.resolve(server_ip_, std::to_string(data_port_), resolve_ec);
    if (resolve_ec) {
        spdlog::error("OTP {}: failed to resolve data endpoint {}:{} ({})",
            otp, server_ip_, data_port_, resolve_ec.message());
        return;
    }

    asio::async_connect(*data_sock, endpoints,
        [self, data_sock, otp](const asio::error_code& ec, const tcp::endpoint&) {
            if (ec) {
                spdlog::error("OTP {}: failed to connect to data port: {}", otp, ec.message());
                close_socket(data_sock);
                return;
            }

            auto pkt = std::make_shared<Packet>(Packet{htonl(self->id_), htonl(otp)});

            asio::async_write(*data_sock, asio::buffer(pkt.get(), sizeof(Packet)),
                [self, data_sock, pkt, otp](const asio::error_code& ec_write, std::size_t) {
                    if (ec_write) {
                        spdlog::error("OTP {}: failed to send auth packet: {}", otp, ec_write.message());
                        close_socket(data_sock);
                        return;
                    }

                    auto buffer = std::make_shared<std::array<char, 4096>>();
                    data_sock->async_read_some(asio::buffer(*buffer),
                        [self, data_sock, buffer, otp](const asio::error_code& ec_read, std::size_t bytes_read) {
                            if (ec_read || bytes_read == 0) {
                                if (ec_read == asio::error::eof || bytes_read == 0) {
                                    spdlog::error("OTP {}: data channel closed before first payload", otp);
                                } else {
                                    spdlog::error("OTP {}: first data read failed: {}", otp, ec_read.message());
                                }
                                close_socket(data_sock);
                                return;
                            }

                            asio::error_code ec_addr;
                            auto address = asio::ip::make_address(self->local_ip_, ec_addr);
                            if (ec_addr) {
                                spdlog::error("OTP {}: invalid LOCAL_IP '{}': {}",
                                    otp, self->local_ip_, ec_addr.message());
                                close_socket(data_sock);
                                return;
                            }

                            auto client_sock = std::make_shared<tcp::socket>(self->io_);
                            auto local_ep = tcp::endpoint(address, self->local_port_);

                            client_sock->async_connect(local_ep,
                                [self, data_sock, client_sock, buffer, bytes_read, otp](const asio::error_code& ec_conn) {
                                    if (ec_conn) {
                                        spdlog::error("OTP {}: failed to connect to local {}:{} ({})",
                                            otp, self->local_ip_, self->local_port_, ec_conn.message());
                                        close_socket(client_sock);
                                        close_socket(data_sock);
                                        return;
                                    }

                                    asio::async_write(*client_sock, asio::buffer(buffer->data(), bytes_read),
                                        [self, data_sock, client_sock, otp](const asio::error_code& ec_write2, std::size_t) {
                                            if (ec_write2) {
                                                spdlog::error("OTP {}: failed to forward first payload to local service: {}",
                                                    otp, ec_write2.message());
                                                close_socket(client_sock);
                                                close_socket(data_sock);
                                                return;
                                            }

                                            TunnelPair pair;
                                            pair.data_socket = data_sock;
                                            pair.client_socket = client_sock;
                                            pair.pair_id = self->make_pair_id();

                                            spdlog::info("OTP {}: tunnel pair {} established", otp, pair.pair_id);
                                            self->start_splice(pair);
                                        });
                                });
                        });
                });
        });
}

void TunnelClient::splice_loop(std::shared_ptr<tcp::socket> in_sock,
    std::shared_ptr<tcp::socket> out_sock,
    uint64_t pair_id)
{
    auto self = shared_from_this();
    auto buffer = std::make_shared<std::array<char, BuffSize>>();
    auto do_read = std::make_shared<std::function<void()>>();

    *do_read = [self, in_sock, out_sock, pair_id, buffer, do_read]() mutable {
        in_sock->async_read_some(
            asio::buffer(*buffer),
            [self, in_sock, out_sock, pair_id, buffer, do_read](const asio::error_code& ec, std::size_t bytes) {
                if (ec || bytes == 0) {
                    if (ec &&
                        ec != asio::error::eof &&
                        ec != asio::error::operation_aborted) {
                        spdlog::error("Pair {}: read error ({}): {}",
                            pair_id, ec.value(), ec.message());
                    }
                    *do_read = nullptr;
                    self->remove_pair(pair_id);

                    return;
                }

                asio::async_write(
                    *out_sock,
                    asio::buffer(buffer->data(), bytes),
                    [self, pair_id, do_read](const asio::error_code& ec_write, std::size_t) {
                        if (ec_write) {
                            if (ec_write != asio::error::eof &&
                                ec_write != asio::error::operation_aborted) {
                                spdlog::error("Pair {}: write error ({}): {}",
                                    pair_id, ec_write.value(), ec_write.message());

                            }
                            *do_read = nullptr;
                            self->remove_pair(pair_id);
                            return;
                        }

                        (*do_read)();
                    });
            });
    };

    (*do_read)();
}

void TunnelClient::start_splice(const TunnelPair& pair)
{
    {
        std::lock_guard<std::mutex> lock(link_pool_mutex_);
        link_pool_.push_back(pair);
    }

    splice_loop(pair.client_socket, pair.data_socket, pair.pair_id);
    splice_loop(pair.data_socket, pair.client_socket, pair.pair_id);
}

uint64_t TunnelClient::make_pair_id()
{
    for (;;) {
        uint64_t id = next_pair_id_.fetch_add(1, std::memory_order_relaxed);
        if (id == 0) {
            continue;
        }

        std::lock_guard<std::mutex> lock(link_pool_mutex_);
        auto it = std::find_if(link_pool_.begin(), link_pool_.end(),
            [id](const TunnelPair& p) { return p.pair_id == id; });

        if (it == link_pool_.end()) {
            return id;
        }
    }
}

void TunnelClient::remove_pair(uint64_t pair_id)
{
    TunnelPair pair;

    {
        std::lock_guard<std::mutex> lock(link_pool_mutex_);
        auto it = std::find_if(link_pool_.begin(), link_pool_.end(),
            [pair_id](const TunnelPair& p) { return p.pair_id == pair_id; });

        if (it == link_pool_.end()) {
            return;
        }

        pair = *it;
        link_pool_.erase(it);
    }

    if (pair.closing && pair.closing->exchange(true, std::memory_order_acq_rel)) {
        return;
    }

    close_socket(pair.client_socket);
    close_socket(pair.data_socket);
    spdlog::debug("Pair {} closed", pair_id);
}

void TunnelClient::remove_all_pairs()
{
    std::vector<TunnelPair> pairs;

    {
        std::lock_guard<std::mutex> lock(link_pool_mutex_);
        pairs.swap(link_pool_);
    }

    for (auto& p : pairs) {
        if (p.closing && p.closing->exchange(true, std::memory_order_acq_rel)) {
            continue;
        }
        close_socket(p.client_socket);
        close_socket(p.data_socket);
    }

    if (!pairs.empty()) {
        spdlog::info("Closed {} tunnel pair(s)", pairs.size());
    }
}

uint16_t TunnelClient::get_pool_size()
{
    std::lock_guard<std::mutex> lock(link_pool_mutex_);
    return static_cast<uint16_t>(link_pool_.size());
}

uint64_t TunnelClient::allocate_pair_id_for_test()
{
    return make_pair_id();
}

void TunnelClient::add_pair_for_test(const TunnelPair& pair)
{
    std::lock_guard<std::mutex> lock(link_pool_mutex_);
    link_pool_.push_back(pair);
}
