"""Adapt the pinned upstream diagnostic client to a private, line-based IPC."""
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
s = path.read_text()

def replace(old, new):
    global s
    if s.count(old) != 1:
        raise RuntimeError("Unexpected upstream source")
    s = s.replace(old, new)

a = s.index("    void event(const ClientAPI::Event &ev) override")
b = s.index("    void handle_dpc1_protocol", a)
s = s[:a] + r'''    void event(const ClientAPI::Event &ev) override
    {
        if (ev.name == "RESOLVE" || ev.name == "WAIT" || ev.name == "GET_CONFIG" ||
            ev.name == "ASSIGN_IP" || ev.name == "ADD_ROUTES" || ev.name == "TRANSPORT_ERROR" ||
            ev.name == "RECONNECTING" || ev.name == "CLIENT_RESTART" || ev.name == "CONNECTED" ||
            ev.name == "DISCONNECTED" || ev.name == "CONNECTION_TIMEOUT" || ev.name == "INACTIVE_TIMEOUT" ||
            ev.name == "SESSION_EXPIRED" || ev.name == "TUN_SETUP_FAILED" || ev.name == "TUN_ERROR" ||
            ev.name == "AUTH_PENDING" || ev.name == "AUTH_FAILED" || ev.name == "NEED_CREDS" ||
            ev.name == "TLS_ALERT_HANDSHAKE_FAILURE" || ev.name == "CLIENT_HALT" || ev.name == "CLIENT_SETUP" ||
            ev.name == "DYNAMIC_CHALLENGE" || ev.name == "COMPRESS_ERROR" ||
            ev.name == "CERT_VERIFY_FAIL" || ev.name == "TLS_ALERT_BAD_CERTIFICATE" ||
            ev.name == "TLS_ALERT_UNKNOWN_CA" || ev.name == "TLS_VERSION_MIN" ||
            ev.name == "SSL_CA_MD_TOO_WEAK" || ev.name == "SSL_CA_KEY_TOO_SMALL" || ev.name == "EPKI_ERROR")
            quiet_port_status((std::string("QD:") + ev.name).c_str());
        if (ev.name == "TRANSPORT_ERROR")
        {
            if (ev.info.find("reset") != std::string::npos)
                quiet_port_status("QD:TRANSPORT_RESET");
            else if (ev.info.find("EOF") != std::string::npos)
                quiet_port_status("QD:TRANSPORT_EOF");
            else if (ev.info.find("refused") != std::string::npos)
                quiet_port_status("QD:TRANSPORT_REFUSED");
        }

        if (ev.name == "DYNAMIC_CHALLENGE")
            dc_cookie = ev.info;
        else if (ev.name == "CONNECTED")
            std::cout << "QP:online" << std::endl;
        else if (ev.name == "CONNECTING" || ev.name == "RECONNECTING")
            std::cout << "QP:connecting" << std::endl;
        else if (ev.name == "DISCONNECTED")
            std::cout << "QP:disconnected" << std::endl;
        else if (ev.name == "AUTH_FAILED")
            std::cout << "QP:auth_failed" << std::endl;
        else if (ev.name == "CERT_VERIFY_FAIL" || ev.name == "CERT_VERIFY_FAILED")
            std::cout << "QP:certificate_error" << std::endl;
        else if (ev.name == "PROXY_NEED_CREDS" ||
                 (ev.name == "INFO" && (string::starts_with(ev.info, "OPEN_URL:") ||
                  string::starts_with(ev.info, "WEB_AUTH:") ||
                  string::starts_with(ev.info, "CR_TEXT:"))))
            std::cout << "QP:unsupported" << std::endl;
    }

''' + s[b:]
replace('    void log(const ClientAPI::LogInfo &log) override\n    {\n        std::lock_guard<std::mutex> lock(log_mutex);\n        std::cout << date_time() << \' \' << log.text << std::flush;\n    }',
r'''    void log(const ClientAPI::LogInfo &log) override
    {
        // Only fixed locally generated categories; do not forward log text.
        const std::string prefix = "Session invalidated: ";
        if (!string::starts_with(log.text, prefix))
            return;
        const auto end = log.text.find_first_of("\r\n", prefix.size());
        const auto reason = log.text.substr(prefix.size(), end - prefix.size());
        if (reason == "KEEPALIVE_TIMEOUT")
            quiet_port_status("QD:KEEPALIVE_TIMEOUT");
        else if (reason == "PRIMARY_EXPIRE")
            quiet_port_status("QD:PRIMARY_EXPIRE");
        else if (reason == "HANDSHAKE_TIMEOUT")
            quiet_port_status("QD:HANDSHAKE_TIMEOUT");
        else
            quiet_port_status("QD:SESSION_INVALIDATED");
    }''')
replace('                        const ClientAPI::EvalConfig eval = client.eval_config(config);',
r'''                        const ClientAPI::EvalConfig eval = client.eval_config(config);''')
replace('                            if (username.empty())\n                                OPENVPN_THROW_EXCEPTION("need creds");',
r'''                            if (dynamicChallengeCookie.empty())
                            {
                                if (!std::getline(std::cin, username) || !std::getline(std::cin, password)
                                    || username.empty() || password.empty())
                                {
                                    std::cout << "QP:auth_failed" << std::endl;
                                    return 1;
                                }
                                if (!eval.staticChallenge.empty())
                                {
                                    std::cout << "QP:otp" << std::endl;
                                    if (!std::getline(std::cin, response) || response.size() != 6
                                        || response.find_first_not_of("0123456789") != std::string::npos)
                                        return 1;
                                }
                            }''')
replace('                            std::cout << "ENTER RESPONSE" << std::endl;',
        '                            std::cout << "QP:otp" << std::endl;')
replace('                            if (!response.empty())\n                            {\n                                dynamicChallengeCookie',
        '                            if (response.size() == 6 && response.find_first_not_of("0123456789") == std::string::npos)\n                            {\n                                dynamicChallengeCookie')
# Status frames have their own descriptor: raw library or server text can never
# impersonate an event. Arguments and environment never contain credentials.
import re
s = re.sub(r'std::cout << "(QP:[a-z_]+)" << std::endl;', r'quiet_port_status("\1");', s)
s = r'''#include <cstdio>
#include <cstdlib>
#include <unistd.h>
static void quiet_port_status(const char *status)
{
    const char *fd = std::getenv("QUIET_PORT_OVPN3_STATUS_FD");
    if (fd)
        dprintf(std::atoi(fd), "%s\n", status);
}
''' + s
path.write_text(s)
