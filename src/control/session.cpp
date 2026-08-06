#include "control/session.h"

#include "logging/logging.h"
#include "protocol/packet.h"

#include <array>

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
        asio::ssl::context::no_sslv3);
    ctx.use_certificate_chain(asio::buffer(config.CERTIFICATE.data(), config.CERTIFICATE.size()));
    ctx.use_private_key(asio::buffer(config.PRIVATE_KEY.data(), config.PRIVATE_KEY.size()), asio::ssl::context::pem);
    ctx.add_certificate_authority(
        asio::buffer(config.TRUSTED_SERVER_CERTIFICATE.data(), config.TRUSTED_SERVER_CERTIFICATE.size()));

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
    session->client = std::make_shared<TunnelClient>(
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

            switch (type) {
            case protocol::kCmdConnect:
                session->client->connectToServer(value);
                break;

            case protocol::kCmdPing: {
                auto pong_pkt = std::make_shared<Packet>();
                pong_pkt->type = htonl(protocol::kCmdPong);
                pong_pkt->value = htonl(value);

                asio::async_write(
                    *session->control,
                    asio::buffer(pong_pkt.get(), sizeof(Packet)),
                    [session, pong_pkt](const asio::error_code& write_ec, std::size_t) {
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
