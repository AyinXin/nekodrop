# Enables the Realtek RTL8812CU (0BDA:C812), Jaguar3 rtl8822c, in the RTL
# radio daemon. Runs AFTER patch-radio-rtl.py / patch-radio-usb.py /
# patch-radio-c822.py / patch-radio-win10.py / patch-radio-8821cu.py /
# patch-radio-c821.py in build-radio-rtl.ps1.
#
# - radio/CMakeLists.txt: DEVOURER_JAGUAR3_8822C is forced OFF by the
#   per-chip foreach for every chip the PCIe-only daemon does not build.
#   devourer's WiFiDriver::CreateRadio dispatches on the SYS_CFG2 chip-id
#   (not the PID), so enabling the chip compiles the Jaguar3 path that
#   already implements the RTL8812CU / RTL8822CU family (hal8822c firmware,
#   src/jaguar3). Evidence: devourer CMake option
#   DEVOURER_JAGUAR3_8822C "RTL8812CU / 8822CU (Jaguar3, rtl8822c)" and the
#   known USB product id 0xc812 in examples/rx|tx (Jaguar3 CU).
# - winawdl_radio.cpp: the --usb gate widened by patch-radio-8821cu.py
#   accepts the Kestrel PID table plus 0bda:c820 / 0bda:c811 (Jaguar2
#   C8821C). Add 0bda:c812 (Jaguar3 rtl8822c, single-function Wi-Fi
#   device) so the same SYS_CFG2 dispatch path can claim it.
#
# Idempotent; exits with an error when the anchors moved.
import pathlib
import sys

NL = chr(10)
root = pathlib.Path(sys.argv[1])

# --- 1. radio/CMakeLists.txt: enable the Jaguar3 8822C compile ---------
cmake = root / 'radio' / 'CMakeLists.txt'
text = cmake.read_text(encoding='utf-8')
ANCHOR = 'set(DEVOURER_KESTREL_8852C ON CACHE BOOL "" FORCE)'
LINE = 'set(DEVOURER_JAGUAR3_8822C ON CACHE BOOL "" FORCE)'
if LINE in text:
    print('radio/CMakeLists.txt: DEVOURER_JAGUAR3_8822C already enabled')
else:
    if text.count(ANCHOR) != 1:
        sys.exit('radio/CMakeLists.txt: KESTREL anchor moved; update patch-radio-8812cu.py')
    text = text.replace(ANCHOR, ANCHOR + NL + LINE, 1)
    cmake.write_text(text, encoding='utf-8')
    print('radio/CMakeLists.txt: enabled DEVOURER_JAGUAR3_8822C for RTL8812CU')

# --- 2. winawdl_radio.cpp: let 0bda:c812 through the --usb gate --------
radio = root / 'radio' / 'winawdl_radio.cpp'
rtext = radio.read_text(encoding='utf-8')
if 'pid == 0xc812' in rtext:
    print('winawdl_radio.cpp: RTL8812CU USB gate already open')
elif 'pid == 0xc811' in rtext:
    OLD = '!(vid == 0x0bda && (pid == 0xc820 || pid == 0xc811))'
    NEW = '!(vid == 0x0bda && (pid == 0xc820 || pid == 0xc811 || pid == 0xc812))'
    if rtext.count(OLD) != 1:
        sys.exit('winawdl_radio.cpp: 8821/8811 USB gate moved; update patch-radio-8812cu.py')
    rtext = rtext.replace(OLD, NEW, 1)
    MSG_OLD = '(Kestrel, or RTL8821CU/RTL8811CU 0bda:c820/c811)'
    MSG_NEW = '(Kestrel, RTL8821CU/RTL8811CU 0bda:c820/c811, or RTL8812CU 0bda:c812)'
    if rtext.count(MSG_OLD) == 1:
        rtext = rtext.replace(MSG_OLD, MSG_NEW, 1)
    C811_COMMENT = 'ids (0bda:c820 RTL8821CU, 0bda:c811 RTL8811CU; Jaguar2 C8821C) are dispatched'
    C812_COMMENT = 'ids (0bda:c820 RTL8821CU, 0bda:c811 RTL8811CU; Jaguar2 C8821C) and the 8822C' + NL + '     * id (0bda:c812 RTL8812CU; Jaguar3 rtl8822c) are dispatched'
    if rtext.count(C811_COMMENT) == 1:
        rtext = rtext.replace(C811_COMMENT, C812_COMMENT, 1)
    radio.write_text(rtext, encoding='utf-8')
    print('winawdl_radio.cpp: --usb accepts RTL8812CU (0bda:c812)')
else:
    sys.exit('winawdl_radio.cpp: --usb gate not found; run patch-radio-usb.py and patch-radio-8821cu.py first')
