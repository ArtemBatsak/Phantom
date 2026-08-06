#include "server/server_class.h"

namespace {
constexpr uint32_t kCmdPing = 1;
constexpr uint32_t kCmdConnect = 2;
constexpr uint32_t kCmdPong = 3;
}

void Session::teardown(std::string_view reason)
{
    if (tearing_down.exchange(true, std::memory_order_acq_rel)) {
        return;
    }

    spdlog::warn("Session teardown: {}", reason);

    if (client) {
        client->remove_all_pairs();
    }

    if (control) {
        asio::error_code ec;
        auto& lowest = control->lowest_layer();
        lowest.cancel(ec);
        if (lowest.is_open()) {
            lowest.shutdown(tcp::socket::shutdown_both, ec);
            lowest.close(ec);
        }
    }

    io.stop();
}

void connect_to_obelisk_server(std::shared_ptr<Session> session, Config config)
{
    asio::ssl::context ctx(asio::ssl::context::tlsv12_client);
    ctx.set_verify_mode(asio::ssl::verify_peer);
    ctx.set_options(
        asio::ssl::context::default_workarounds |
        asio::ssl::context::no_sslv2 |
        asio::ssl::context::no_sslv3
    );
    ctx.use_certificate_chain(asio::buffer(config.CERTIFICATE.data(), config.CERTIFICATE.size()));
    ctx.use_private_key(asio::buffer(config.PRIVATE_KEY.data(), config.PRIVATE_KEY.size()), asio::ssl::context::pem);
    ctx.add_certificate_authority(asio::buffer(config.TRUSTED_SERVER_CERTIFICATE.data(), config.TRUSTED_SERVER_CERTIFICATE.size()));

    auto ssl_sock = std::make_shared<asio::ssl::stream<tcp::socket>>(session->io, ctx);
    session->control = ssl_sock;

    tcp::resolver resolver(session->io);
    asio::error_code resolve_ec;
    auto endpoints = resolver.resolve(config.SERVER_IP, std::to_string(config.CONTROL_PORT), resolve_ec);
    if (resolve_ec) {
        spdlog::error("Failed to resolve {}:{} ({})", config.SERVER_IP, config.CONTROL_PORT, resolve_ec.message());
        session->teardown("resolve failed");
        return;
    }

    asio::async_connect(ssl_sock->lowest_layer(), endpoints,
        [session, ssl_sock, config](const asio::error_code& ec, const tcp::endpoint&) {
            if (ec) {
                spdlog::error("Connect failed: {}", ec.message());
                session->teardown("control connect failed");
                return;
            }

            ssl_sock->async_handshake(asio::ssl::stream_base::client,
                [session, ssl_sock, config](const asio::error_code& ec) {
                    if (ec) {
                        spdlog::error("SSL handshake failed: {}", ec.message());
                        session->teardown("ssl handshake failed");
                        return;
                    }

                    spdlog::info("Connected and SSL handshake successful with server at {}:{}",
                        config.SERVER_IP, config.CONTROL_PORT);

                    auto req_buf = std::make_shared<std::array<uint32_t, 2>>();
                    (*req_buf)[0] = htonl(config.ID_CLIENT);
                    (*req_buf)[1] = htonl(config.POOL_SIZE);

                    asio::async_write(*ssl_sock, asio::buffer(*req_buf),
                        [session, ssl_sock, req_buf, config](const asio::error_code& ec, std::size_t) {
                            if (ec) {
                                spdlog::error("Failed to send auth request: {}", ec.message());
                                session->teardown("auth write failed");
                                return;
                            }

                            auto resp_buf = std::make_shared<std::array<uint32_t, 3>>();
                            asio::async_read(*ssl_sock, asio::buffer(*resp_buf),
                                [session, ssl_sock, resp_buf, config](const asio::error_code& ec, std::size_t bytes_read) {
                                    if (ec || bytes_read != sizeof(*resp_buf)) {
                                        spdlog::error("Failed to read auth response: {}", ec.message());
                                        session->teardown("auth read failed");
                                        return;
                                    }

                                    uint32_t server_id = ntohl((*resp_buf)[0]);
                                    uint32_t client_port = ntohl((*resp_buf)[1]);
                                    uint32_t data_port = ntohl((*resp_buf)[2]);

                                    if (server_id != config.ID_CLIENT) {
                                        spdlog::error("Authorization failed: server returned ID {}, expected {}",
                                            server_id, config.ID_CLIENT);
                                        session->teardown("authorization failed");
                                        return;
                                    }

                                    spdlog::info("Authorized with server. Assigned client port: {}, data port: {}",
                                        client_port, data_port);
                                    create_client(session, data_port, client_port, config);
                                });
                        });
                });
        });
}

void create_client(std::shared_ptr<Session> session,
    uint32_t data_port,
    uint32_t client_port,
    const Config& config)
{
    (void)client_port;
    session->client = std::make_shared<Client>(
        config.ID_CLIENT,
        config.SERVER_IP,
        config.LOCAL_IP,
        config.LOCAL_PORT,
        static_cast<uint16_t>(data_port),
        session->io);
    async_receive_command(session);
}

void async_receive_command(std::shared_ptr<Session> session)
{
    auto packet = std::make_shared<Packet>();

    asio::async_read(*session->control, asio::buffer(packet.get(), sizeof(Packet)),
        [session, packet](asio::error_code ec, std::size_t length) {
            if (ec || length != sizeof(Packet)) {
                if (ec == asio::error::operation_aborted) {
                    spdlog::info("Control channel read cancelled");
                } else {
                    spdlog::error("Control socket read error: {} (bytes={})", ec.message(), length);
                }
                session->teardown("control channel closed");
                return;
            }

            uint32_t type = ntohl(packet->type);
            uint32_t value = ntohl(packet->value);
            spdlog::debug("Control command: type={}, value={}", type, value);

            switch (type)
            {
            case kCmdConnect:
                session->client->connectToServer(value);
                break;

            case kCmdPing:
            {
                auto pong_pkt = std::make_shared<Packet>();
                pong_pkt->type = htonl(kCmdPong);
                pong_pkt->value = htonl(value);

                asio::async_write(
                    *session->control,
                    asio::buffer(pong_pkt.get(), sizeof(Packet)),
                    [session, pong_pkt](const asio::error_code& write_ec, std::size_t)
                    {
                        if (write_ec) {
                            spdlog::error("Failed to send PONG response: {}", write_ec.message());
                            session->teardown("pong write failed");
                        }
                    });
                break;
            }

            default:
                spdlog::warn("Unknown command type {} value {}", type, value);
                break;
            }

            async_receive_command(session);
        });
}

Client::Client(const uint32_t id,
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

void Client::close_socket(const std::shared_ptr<tcp::socket>& sock)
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

void Client::connectToServer(uint32_t otp)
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
        [self, data_sock, otp](const asio::error_code& ec, const tcp::endpoint&)
        {
            if (ec) {
                spdlog::error("OTP {}: failed to connect to data port: {}", otp, ec.message());
                close_socket(data_sock);
                return;
            }

            auto pkt = std::make_shared<Packet>(Packet{htonl(self->id_), htonl(otp)});

            asio::async_write(*data_sock, asio::buffer(pkt.get(), sizeof(Packet)),
                [self, data_sock, pkt, otp](const asio::error_code& ec_write, std::size_t)
                {
                    if (ec_write) {
                        spdlog::error("OTP {}: failed to send auth packet: {}", otp, ec_write.message());
                        close_socket(data_sock);
                        return;
                    }

                    auto buffer = std::make_shared<std::array<char, 4096>>();
                    data_sock->async_read_some(asio::buffer(*buffer),
                        [self, data_sock, buffer, otp](const asio::error_code& ec_read, std::size_t bytes_read)
                        {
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
                                [self, data_sock, client_sock, buffer, bytes_read, otp](const asio::error_code& ec_conn)
                                {
                                    if (ec_conn) {
                                        spdlog::error("OTP {}: failed to connect to local {}:{} ({})",
                                            otp, self->local_ip_, self->local_port_, ec_conn.message());
                                        close_socket(client_sock);
                                        close_socket(data_sock);
                                        return;
                                    }

                                    asio::async_write(*client_sock, asio::buffer(buffer->data(), bytes_read),
                                        [self, data_sock, client_sock, otp](const asio::error_code& ec_write2, std::size_t)
                                        {
                                            if (ec_write2) {
                                                spdlog::error("OTP {}: failed to forward first payload to local service: {}",
                                                    otp, ec_write2.message());
                                                close_socket(client_sock);
                                                close_socket(data_sock);
                                                return;
                                            }

                                            link_par pair;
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

void Client::splice_loop(std::shared_ptr<tcp::socket> in_sock,
    std::shared_ptr<tcp::socket> out_sock,
    uint64_t pair_id)
{
    auto self = shared_from_this();
    auto buffer = std::make_shared<std::array<char, BuffSize>>();
    auto do_read = std::make_shared<std::function<void()>>();

    *do_read = [self, in_sock, out_sock, pair_id, buffer, do_read]() mutable
        {
            in_sock->async_read_some(
                asio::buffer(*buffer),
                [self, in_sock, out_sock, pair_id, buffer, do_read]
                (const asio::error_code& ec, std::size_t bytes)
                {
                    if (ec || bytes == 0) {
                        if (ec &&
                            ec != asio::error::eof &&
                            ec != asio::error::operation_aborted) {
                            spdlog::error("Pair {}: read error ({}): {}",
                                pair_id, ec.value(), ec.message());
                        }
                        self->remove_pair(pair_id);
                        return;
                    }

                    asio::async_write(
                        *out_sock,
                        asio::buffer(buffer->data(), bytes),
                        [self, pair_id, do_read]
                        (const asio::error_code& ec_write, std::size_t)
                        {
                            if (ec_write) {
                                if (ec_write != asio::error::eof &&
                                    ec_write != asio::error::operation_aborted) {
                                    spdlog::error("Pair {}: write error ({}): {}",
                                        pair_id, ec_write.value(), ec_write.message());
                                }
                                self->remove_pair(pair_id);
                                return;
                            }

                            (*do_read)();
                        }
                    );
                }
            );
        };

    (*do_read)();
}

void Client::start_splice(const link_par& pair)
{
    {
        std::lock_guard<std::mutex> lock(link_pool_mutex_);
        link_pool_.push_back(pair);
    }

    splice_loop(pair.client_socket, pair.data_socket, pair.pair_id);
    splice_loop(pair.data_socket, pair.client_socket, pair.pair_id);
}

uint64_t Client::make_pair_id()
{
    for (;;) {
        uint64_t id = next_pair_id_.fetch_add(1, std::memory_order_relaxed);
        if (id == 0) continue;

        std::lock_guard<std::mutex> lock(link_pool_mutex_);
        auto it = std::find_if(link_pool_.begin(), link_pool_.end(),
            [id](const link_par& p) { return p.pair_id == id; });

        if (it == link_pool_.end())
            return id;
    }
}

void Client::remove_pair(uint64_t pair_id)
{
    link_par pair;

    {
        std::lock_guard<std::mutex> lock(link_pool_mutex_);
        auto it = std::find_if(link_pool_.begin(), link_pool_.end(),
            [pair_id](const link_par& p) { return p.pair_id == pair_id; });

        if (it == link_pool_.end()) {
            return;
        }

        pair = *it;
        link_pool_.erase(it);
    }

    // Only the first claimant closes sockets; the other splice direction may race here.
    if (pair.closing && pair.closing->exchange(true, std::memory_order_acq_rel)) {
        return;
    }

    close_socket(pair.client_socket);
    close_socket(pair.data_socket);
    spdlog::debug("Pair {} closed", pair_id);
}

void Client::remove_all_pairs()
{
    std::vector<link_par> pairs;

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

uint16_t Client::get_pool_size()
{
    std::lock_guard<std::mutex> lock(link_pool_mutex_);
    return static_cast<uint16_t>(link_pool_.size());
}

uint64_t Client::allocate_pair_id_for_test()
{
    return make_pair_id();
}

void Client::add_pair_for_test(const link_par& pair)
{
    std::lock_guard<std::mutex> lock(link_pool_mutex_);
    link_pool_.push_back(pair);
}
