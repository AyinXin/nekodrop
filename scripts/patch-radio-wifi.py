# Applies nekodrop's Wi-Fi station / scan changes to the RTL radio daemon.
# The new sources live in the repository's rtlwifi/ directory; build-radio-rtl.ps1
# copies them into third_party/winawdl/radio/rtlwifi before configuring.
# Idempotent; exits with an error when an anchor moved.
import pathlib
import sys

NL = chr(10)
root = pathlib.Path(sys.argv[1])
radio = root / 'radio' / 'winawdl_radio.cpp'
text = radio.read_text(encoding='utf-8')

def patch_once(src, old, new, what):
    if new in src:
        return src
    if src.count(old) != 1:
        sys.exit(f'winawdl_radio.cpp: anchor moved for {what} ({src.count(old)} matches)')
    return src.replace(old, new, 1)

# 1. include the engine headers
text = patch_once(text, '#include "reorder_buffer.h"',
                  '#include "reorder_buffer.h"' + NL + '#include "rtlwifi/wifi_engine.h"', 'include')
text = patch_once(text, '#include "rtlwifi/wifi_engine.h"',
                  '#include "rtlwifi/wifi_engine.h"' + NL + '#include "rtlwifi/ap_engine.h"', 'ap include')

# 2. Options + --sta-config / --ap-config parsing
STATION_OPTION = '  std::string sta_config; /* nekodrop: sta.conf, run the Wi-Fi station */' + NL
AP_OPTION = '  std::string ap_config; /* nekodrop: ap.conf, host the WLAN Direct AP */' + NL
if AP_OPTION not in text:
    if STATION_OPTION in text:
        # Station patch already applied: add the AP option after it.
        text = patch_once(text, STATION_OPTION, STATION_OPTION + AP_OPTION, 'Options (ap)')
    else:
        # Fresh tree: add both options in one edit.
        text = patch_once(text,
            '  std::string usb_id; /* nekodrop (USB): vid:pid, empty = PCIe */' + NL + '};',
            '  std::string usb_id; /* nekodrop (USB): vid:pid, empty = PCIe */' + NL +
            STATION_OPTION + AP_OPTION + '};',
            'Options')
text = patch_once(text,
    '    else if (argument == "--usb" && i + 1 < argc)' + NL + '      options.usb_id = argv[++i];',
    '    else if (argument == "--usb" && i + 1 < argc)' + NL + '      options.usb_id = argv[++i];' + NL +
    '    else if (argument == "--sta-config" && i + 1 < argc)' + NL + '      options.sta_config = argv[++i];',
    'parse_options')
text = patch_once(text,
    '    else if (argument == "--sta-config" && i + 1 < argc)' + NL + '      options.sta_config = argv[++i];',
    '    else if (argument == "--sta-config" && i + 1 < argc)' + NL + '      options.sta_config = argv[++i];' + NL +
    '    else if (argument == "--ap-config" && i + 1 < argc)' + NL + '      options.ap_config = argv[++i];',
    'parse_options (ap)')

# 3. stdin thread + station mode dispatch before the AWDL session. The service
#    marks the radio On only on its "ready on channel" line; a station launch
#    never reaches the AWDL one below, so the dispatch says it first.
STATION_ANCHOR = '  Session session;' + NL + '  session.block_ack_enabled = options->block_ack;'
STATION_CALL = '    const int rc = rtlwifi::run_station(*radio, options->sta_config, logger);'
READY_LINE = '    logger->info("radio: ready on channel {}, Wi-Fi station", channel);'
if 'rtlwifi::run_station(*radio' in text:
    # An earlier revision is applied: add the Ready line when it is missing.
    if 'Wi-Fi station", channel' not in text:
        if text.count(STATION_CALL) != 1:
            sys.exit('winawdl_radio.cpp: station dispatch anchor moved (upgrade)')
        text = text.replace(STATION_CALL, READY_LINE + NL + STATION_CALL, 1)
else:
    text = patch_once(text, STATION_ANCHOR,
        '  rtlwifi::start_stdin_thread();' + NL +
        '  if (!options->sta_config.empty()) {' + NL + READY_LINE + NL + STATION_CALL + NL +
        '    g_devourer_should_stop = true;' + NL + '    return rc;' + NL + '  }' + NL +
        STATION_ANCHOR,
        'station dispatch')

# 3b. AP dispatch (WLAN Direct group owner): same ready-line contract as the
#     station, then the AP engine owns the radio until it is asked to stop.
AP_DISPATCH = ('  if (!options->ap_config.empty()) {' + NL +
    '    logger->info("radio: ready on channel {}, WLAN Direct AP", channel);' + NL +
    '    const int rc = rtlwifi::run_ap(*radio, options->ap_config, logger);' + NL +
    '    g_devourer_should_stop = true;' + NL +
    '    return rc;' + NL + '  }')
text = patch_once(text,
    '    const int rc = rtlwifi::run_station(*radio, options->sta_config, logger);' + NL +
    '    g_devourer_should_stop = true;' + NL + '    return rc;' + NL + '  }',
    '    const int rc = rtlwifi::run_station(*radio, options->sta_config, logger);' + NL +
    '    g_devourer_should_stop = true;' + NL + '    return rc;' + NL + '  }' + NL + AP_DISPATCH,
    'ap dispatch')

# 4. AWDL scan requests on the pipe thread, before the blocking client read
text = patch_once(text,
    '    /* Frames wait in the card\'s ring while the client has more ready. */',
    '    {' + NL + '      std::string scan_hex;' + NL +
    '      if (rtlwifi::take_scan_request(scan_hex))' + NL +
    '        rtlwifi::run_awdl_scan(radio, channel, session.width_mhz, scan_hex, logger);' + NL + '    }' + NL +
    '    /* Frames wait in the card\'s ring while the client has more ready. */',
    'scan hook')

# 5. Wi-Fi scans consume frames while they are active (AWDL forwarding off)
text = patch_once(text,
    '    radio->StartRxLoop([&](const Packet &packet) {' + NL +
    '      forward_received(packet, pipe, session, capture.get(), message);',
    '    radio->StartRxLoop([&](const Packet &packet) {' + NL +
    '      if (rtlwifi::scan_rx(packet)) return;' + NL +
    '      forward_received(packet, pipe, session, capture.get(), message);',
    'RX scan hook')

radio.write_text(text, encoding='utf-8')

# CMake: add the engine sources and the BCrypt/advapi32 libraries
cmake = root / 'radio' / 'CMakeLists.txt'
ctext = cmake.read_text(encoding='utf-8')
if 'rtlwifi/wifi_engine.cpp' not in ctext:
    anchor = 'target_include_directories(winawdl_radio PRIVATE "${WINAWDL_ROOT}/upstream/devourer/examples/common")'
    if ctext.count(anchor) != 1:
        sys.exit('radio/CMakeLists.txt: winawdl_radio include anchor moved')
    extra = ('target_sources(winawdl_radio PRIVATE rtlwifi/win_crypto.cpp rtlwifi/wifi_engine.cpp rtlwifi/tap.cpp rtlwifi/ap_engine.cpp)' + NL +
             'target_include_directories(winawdl_radio PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/rtlwifi")' + NL +
             'target_include_directories(winawdl_radio PRIVATE "${WINAWDL_ROOT}/upstream/devourer/src")' + NL +
             'target_link_libraries(winawdl_radio PRIVATE bcrypt advapi32)')
    ctext = ctext.replace(anchor, anchor + NL + extra, 1)
    cmake.write_text(ctext, encoding='utf-8')
elif 'rtlwifi/ap_engine.cpp' not in ctext:
    old = 'rtlwifi/win_crypto.cpp rtlwifi/wifi_engine.cpp rtlwifi/tap.cpp)'
    if ctext.count(old) != 1:
        sys.exit('radio/CMakeLists.txt: rtlwifi source list anchor moved (ap upgrade)')
    ctext = ctext.replace(old, 'rtlwifi/win_crypto.cpp rtlwifi/wifi_engine.cpp rtlwifi/tap.cpp rtlwifi/ap_engine.cpp)', 1)
    cmake.write_text(ctext, encoding='utf-8')
print('patch-radio-wifi: applied')
