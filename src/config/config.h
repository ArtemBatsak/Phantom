#pragma once

#include <cstdint>
#include <string>

struct Config {
    std::string SERVER_IP;
    std::string LOCAL_IP;
    uint16_t CONTROL_PORT = 0;
    uint16_t LOCAL_PORT = 0;
    uint32_t ID_CLIENT = 0;
    uint32_t POOL_SIZE = 0;
    std::string CERTIFICATE;
    std::string PRIVATE_KEY;
    std::string TRUSTED_SERVER_CERTIFICATE;
};

// Load config.json (prompt for missing fields), validate certs, rewrite file.
Config load_config();
