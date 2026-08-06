#include "config/config.h"
#include "control/session.h"
#include "logging/logging.h"

#include <asio.hpp>

#include <atomic>
#include <chrono>
#include <csignal>
#include <memory>
#include <thread>
#include <vector>

namespace {
std::atomic<bool> g_shutdown{false};

void wait_before_reconnect()
{
    constexpr int kSteps = 50;
    constexpr auto kStep = std::chrono::milliseconds(100);

    for (int i = 0; i < kSteps && !g_shutdown.load(std::memory_order_relaxed); ++i) {
        std::this_thread::sleep_for(kStep);
    }
}
}

int main()
{
    init_logging();
    spdlog::info("Phantom starting up...");

    const Config config = load_config();
    spdlog::info(
        "Configuration loaded: SERVER_IP={}, LOCAL_IP={}, CONTROL_PORT={}, LOCAL_PORT={}, ID_CLIENT={}, POOL_SIZE={}",
        config.SERVER_IP,
        config.LOCAL_IP,
        config.CONTROL_PORT,
        config.LOCAL_PORT,
        config.ID_CLIENT,
        config.POOL_SIZE);

    while (!g_shutdown.load(std::memory_order_relaxed)) {
        try {
            asio::io_context io;
            auto session = std::make_shared<Session>(io);

            asio::signal_set signals(io, SIGINT, SIGTERM);
            signals.async_wait([session](const asio::error_code& ec, int signo) {
                if (ec) {
                    return;
                }

                spdlog::info("Caught signal {}, shutting down", signo);
                g_shutdown.store(true, std::memory_order_relaxed);
                session->teardown("signal");
            });

            connect_to_obelisk_server(session, config);

            unsigned int num_threads = std::thread::hardware_concurrency();
            if (num_threads == 0) {
                num_threads = 1;
            }

            spdlog::info("Starting {} worker threads", num_threads);
            std::vector<std::thread> threads;
            threads.reserve(num_threads);

            for (unsigned int i = 0; i < num_threads; ++i) {
                threads.emplace_back([&io]() {
                    io.run();
                });
            }

            for (auto& t : threads) {
                t.join();
            }

            if (session->client) {
                session->client->remove_all_pairs();
            }
        }
        catch (const std::exception& e) {
            spdlog::error("Exception: {}", e.what());
        }

        if (g_shutdown.load(std::memory_order_relaxed)) {
            break;
        }

        spdlog::warn("Session ended; reconnecting in 5 seconds...");
        wait_before_reconnect();
    }

    spdlog::info("Phantom stopped");
    return 0;
}
