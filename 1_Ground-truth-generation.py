"""Ground-truth generation for the ZIOTP2026 dataset.

For every capture (.pcap / .pcapng) found under the data folder, the script writes one CSV row per IEEE 802.15.4 frame
into a `1-Groundtruth/` folder next to the capture (`<capture>_groundtruth.csv`; `.csv.gz` for topology C, whose
captures are large). Each row carries the name and type of the MAC-layer and NWK-layer source and destination devices,
a flag for human-initiated commands, the packet type and the decoded ZCL payload.

The traffic is decrypted with the network key of each topology (NETWORK_KEYS below) and the frame check sequence is read
as a standard ITU-T CRC-16 (the format written by the CC2531 sniffer firmware). Both settings are passed to TShark
explicitly, so that the output does not depend on the preferences of the local Wireshark profile.

usage:  python 1_Ground-truth-generation.py [--root Data] [--tshark /path/to/tshark] [--workers 4]
                                            [--only Topology_C] [--overwrite]
"""
import argparse
import os
import re
from concurrent.futures import ProcessPoolExecutor, as_completed

import pandas as pd
import pyshark

# Network keys, as recovered from the transport-key exchange during device commissioning.
NETWORK_KEYS = {
    'Topology_A': '2fd6b1b929e883d274478f3a2bf8d4ef',
    'Topology_B': '60ca4507229ff82271c615339e526146',
    'Topology_C': '24c08d5b049c80c196fee9b8723cf5fa',
}
WPAN_FCS_FORMAT = 'ITU-T CRC-16'

BROADCAST = {a: ('Broadcast', 'Broadcast') for a in ['0xffff', '0xfffd', '0xfffe', '0xfffc', '0xfffb', '0xfffa']}

# Short (16-bit) address -> (device name, device type). The same physical unit has the same name in every topology
# (matched by IEEE address); a unit that rejoined the network appears with more than one short address.
DEVICES_A = {
    '0x0000': ('Coordinator', 'Coordinator'),
    '0x265e': ('Sonoff Temperature', 'Temperature'),       # 00:12:4b:00:29:0e:fb:6b
    '0x4e52': ('Sonoff Motion 1', 'Motion'),               # 00:12:4b:00:24:53:66:9e
    '0xb815': ('Sonoff Motion 2', 'Motion'),               # 00:12:4b:00:24:53:37:b5
    '0x3181': ('Sonoff Door 1', 'Door'),                   # 00:12:4b:00:2a:59:b1:bb
    '0x0a79': ('Sonoff Door 2', 'Door'),                   # 00:12:4b:00:2a:59:b3:f8
    '0x9989': ('Aqara Motion', 'Motion'),                  # 54:ef:44:10:00:82:12:7f
    '0x5db6': ('Aqara Door 1', 'Door'),
    '0x772c': ('Aqara Door 2', 'Door'),
    '0x61af': ('Aqara Vibration', 'Vibration'),            # 00:15:8d:00:09:e1:93:30
    '0xe011': ('Aqara Button', 'Button'),
    '0xe694': ('Smart Socket', 'Socket'),                  # a4:c1:38:36:0e:35:e3:d8
    '0xc8f0': ('Power Plug 1', 'Socket'),                  # a4:c1:38:78:be:00:91:5c
    '0x6e5f': ('Power Plug 2', 'Socket'),                  # a4:c1:38:7e:23:37:36:e4
    '0x4a30': ('Power Plug 2', 'Socket'),                  # rejoin of 0x6e5f (Scenario 2)
    '0x09ac': ('Ledvance Z3 Plug', 'Socket'),              # f0:d1:b8:00:00:14:f9:11
    '0x82eb': ('Ledvance Smart+ Plug', 'Socket'),          # 7c:b0:3e:aa:0a:08:56:75
    '0x054f': ('Ledvance Bulb', 'Bulb'),                   # f0:d1:b8:00:00:19:18:99
    '0xebe5': ('Moes Bulb', 'Bulb'),                       # a4:c1:38:86:85:3b:80:7a
    '0xa209': ('Philips Lamp 1', 'Bulb'),                  # 00:17:88:01:06:e3:0a:cb
    '0x482d': ('Philips Lamp 2', 'Bulb'),                  # 00:17:88:01:06:e3:0a:f3
    '0xe5c4': ('Philips Lamp 3', 'Bulb'),                  # 00:17:88:01:08:29:fa:29
    '0x2cae': ('Philips Motion', 'Motion'),                # 00:17:88:01:08:68:18:1e
    **BROADCAST,
}

DEVICES_B = {
    '0x0000': ('Coordinator', 'Coordinator'),
    '0x4615': ('Sonoff Temperature', 'Temperature'),
    '0x6a5e': ('Sonoff Temperature 2', 'Temperature'),     # 00:12:4b:00:29:0f:f9:e0
    '0xa462': ('Sonoff Temperature 2', 'Temperature'),     # rejoin of 0x6a5e (Physical Interaction 6)
    '0xd0bb': ('Sonoff Motion 1', 'Motion'),
    '0x045b': ('Sonoff Motion 2', 'Motion'),
    '0x1f29': ('Sonoff Motion 2', 'Motion'),               # rejoin of 0x045b (Physical Interaction 6-7)
    '0x946e': ('Sonoff Door 1', 'Door'),
    '0x7b10': ('Sonoff Door 2', 'Door'),
    '0x27d7': ('Aqara Motion', 'Motion'),
    '0x907b': ('Aqara Door 1', 'Door'),
    '0xe01d': ('Aqara Door 2', 'Door'),
    '0x187a': ('Aqara Vibration', 'Vibration'),
    '0xc31c': ('Aqara Button', 'Button'),
    '0xe1a6': ('Smart Socket', 'Socket'),
    '0x3d95': ('Power Plug 1', 'Socket'),
    '0xa706': ('Power Plug 2', 'Socket'),
    '0xb1bf': ('Power Plug 2', 'Socket'),                  # rejoin of 0xa706 (Physical Interaction 4-7)
    '0x4e11': ('Ledvance Z3 Plug', 'Socket'),
    '0x0112': ('Ledvance Smart+ Plug', 'Socket'),
    '0xec7f': ('Ledvance Bulb', 'Bulb'),
    '0x1e15': ('Moes Bulb', 'Bulb'),
    '0x1cd8': ('Philips Lamp 1', 'Bulb'),
    '0x5bb9': ('Philips Lamp 2', 'Bulb'),
    '0x711c': ('Philips Lamp 3', 'Bulb'),
    '0x059b': ('Philips Motion', 'Motion'),
    '0x48f1': ('Philips Motion', 'Motion'),                # rejoin of 0x059b (Idle 1-3)
    # 0x4308 is a router of a neighbouring network (PAN 0x832c): it is left 'Unknown' on purpose.
    **BROADCAST,
}

DEVICES_C = {
    '0x0000': ('Coordinator', 'Coordinator'),              # TI CC2531 coordinator (00:12:4b:00:1c:dd:05:d1)
    '0x583f': ('Sonoff Temperature', 'Temperature'),
    '0x2295': ('Sonoff Temperature 2', 'Temperature'),
    '0xeb04': ('Sonoff Motion 1', 'Motion'),
    '0x1a20': ('Sonoff Motion 1', 'Motion'),
    '0x2a9e': ('Sonoff Motion 1', 'Motion'),
    '0x75f2': ('Sonoff Motion 1', 'Motion'),
    '0xc87e': ('Sonoff Motion 2', 'Motion'),
    '0x9b5b': ('Sonoff Motion 2', 'Motion'),
    '0x950d': ('Sonoff Motion 2', 'Motion'),
    '0xb1ca': ('Sonoff Door 1', 'Door'),
    '0x5442': ('Sonoff Door 2', 'Door'),
    '0xa5e8': ('Aqara Motion', 'Motion'),
    '0xeac8': ('Aqara Door 3', 'Door'),                    # 00:15:8d:00:08:c9:c7:5a, only in topology C
    '0x5286': ('Aqara Vibration', 'Vibration'),
    '0xe645': ('Aqara Vibration', 'Vibration'),
    '0x62ef': ('Aqara Button', 'Button'),
    '0x719a': ('Aqara Button', 'Button'),
    '0x672f': ('Smart Socket', 'Socket'),
    '0x2f57': ('Smart Socket', 'Socket'),
    '0xe316': ('Power Plug 1', 'Socket'),
    '0x2d02': ('Ledvance Bulb', 'Bulb'),
    '0xc584': ('Philips Lamp 1', 'Bulb'),
    '0x3b0d': ('Philips Lamp 2', 'Bulb'),
    '0x1592': ('Philips Lamp 3', 'Bulb'),
    '0x129f': ('Philips Lamp 3', 'Bulb'),
    '0x3e98': ('Generic Motion', 'Motion'),                # 00:12:4b:00:29:28:02:6b, only in topology C
    **BROADCAST,
}

TOPOLOGIES = {'Topology_A': DEVICES_A, 'Topology_B': DEVICES_B, 'Topology_C': DEVICES_C}

HUMAN_CMD_FIELDS = {
    'zbee_zcl_lighting.color_control.cmd.srv_rx.id',
    'zbee_zcl_general.level_control.cmd.srv_rx.id',
    'zbee_zcl_general.onoff.cmd.srv_rx.id',
    'zbee_zcl_ias.zone.cmd.srv_tx.id',
}
PACKET_TYPE_FIELDS = {
    'zbee_zcl.cmd.id',
    'zbee_zcl_lighting.color_control.cmd.srv_rx.id',
    'zbee_zcl_general.groups.cmd_srv_rx.id',
    'zbee_zcl_general.groups.cmd.srv_tx.id',
    'zbee_zcl_general.level_control.cmd.srv_rx.id',
    'zbee_zcl_general.onoff.cmd.srv_rx.id',
    'zbee_zcl_ias.zone.cmd.srv_tx.id',
    'zbee_zcl_general_ota_cmd_srv_rx_id',
    'zbee_nwk.cmd.id',
}
REPORT_ATTRIBUTES = 0x0a
AQARA_KEEPALIVE = {0xff01, 0x00f7}
COLUMNS = ['Packet Number', 'Device Name', 'Device Type', 'Source Address', 'Destination Address',
           'Device Name Destination', 'Device Type Destination', 'Source Address ZigBee', 'Device Name ZigBee',
           'Device Type ZigBee', 'Destination Address ZigBee', 'Device Name ZigBee Destination',
           'Device Type ZigBee Destination', 'Human Command', 'Packet Type', 'Command String']


# ---------------------------------------------------------------------------------------------------- field helpers
def addr16(value):
    """Short addresses as '0x482d', whatever zero padding the TShark version prints."""
    return None if value is None else '0x%04x' % int(str(value), 16)


def as_int(value):
    """Numeric field printed either in decimal or in hexadecimal, depending on the TShark version."""
    return int(str(value), 0)


def fields(layer):
    return layer._all_fields.values()


def field(layer, name):
    for f in fields(layer):
        if f.name == name:
            return f.show
    return None


def attribute_id(zcl):
    for f in fields(zcl):
        if f.name == 'zbee_zcl.attr.id' or f.name.endswith('.attr_id') or f.name.endswith('.attr.id'):
            return as_int(f.show)
    return None


# ------------------------------------------------------------------------------------------------------- labelling
def detect_cmd(src_addr, packet, dict_mem, device_name):
    """1 if the frame carries a human-initiated command or event, 0 otherwise.

    Commands sent to actuators (on/off, level, colour) and IAS zone notifications are human commands. A Report
    Attributes frame is a human event when an on/off attribute changes value, and, for Aqara sensors, when it is not
    one of their periodic keep-alive reports (manufacturer-specific attributes 0xff01 and 0x00f7).
    """
    if 'ZBEE_ZCL' not in packet:
        return 0
    zcl = packet['ZBEE_ZCL']
    if any(f.name in HUMAN_CMD_FIELDS for f in fields(zcl)):
        return 1
    if src_addr is None or src_addr == '0x0000':
        return 0
    cmd_id = field(zcl, 'zbee_zcl.cmd.id')
    if cmd_id is None or as_int(cmd_id) != REPORT_ATTRIBUTES:
        return 0

    onoff = field(zcl, 'zbee_zcl_general.onoff.attr.onoff')
    if onoff is not None:
        if src_addr in dict_mem and dict_mem[src_addr] != onoff:
            dict_mem[src_addr] = onoff
            return 1
        dict_mem.setdefault(src_addr, onoff)

    if (device_name or '').startswith('Aqara'):
        return 0 if attribute_id(zcl) in AQARA_KEEPALIVE else 1
    return 0


def classify_packet(packet):
    """Packet type: beacon, zdp, ZCL/NWK command name, APS acknowledgement or MAC acknowledgement."""
    try:
        if 'ZBEE_BEACON' in packet:
            return 'beacon'
        if 'ZBEE_ZDP' in packet:
            return 'zdp'
        if 'ZBEE_ZCL' in packet:
            for f in fields(packet['ZBEE_ZCL']):
                if f.name in PACKET_TYPE_FIELDS:
                    return f.showname_value
        if 'ZBEE_APS' in packet and as_int(packet['ZBEE_APS'].type) == 0x02:
            return 'APS: Ack'
        if 'WPAN' in packet and as_int(packet['WPAN'].frame_type) == 0x2:
            return 'Ack'
        if 'ZBEE_NWK' in packet:
            for f in fields(packet['ZBEE_NWK']):
                if f.name in PACKET_TYPE_FIELDS:
                    return f.showname_value
    except Exception as e:
        print(f"Error processing packet: {e}")
    return None


def parse_layer_data(input_string):
    """ZCL layer as printed by pyshark -> {field: value} (repeated fields become lists)."""
    parsed, current = {}, None
    key_value = re.compile(r"^(\w[\w\s]+):\s*(.*)")
    for line in input_string.replace('\r\n', '\n').replace('\r', '\n').split('\n'):
        line = line.strip()
        if not line:
            continue
        m = key_value.match(line)
        if m:
            current = m.group(1)
            if current in parsed:
                parsed[current] = (parsed[current] if isinstance(parsed[current], list) else [parsed[current]]) \
                    + [m.group(2)]
            else:
                parsed[current] = m.group(2)
    return parsed


def strip_ansi(s):
    return re.sub(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])', '', s)


def unescape_utf8(s):
    """pyshark prints non-ASCII bytes as \\xNN escapes: decode them back to UTF-8 text (e.g. the degree sign)."""
    return re.sub(r'(?:\\x[0-9a-fA-F]{2})+',
                  lambda m: bytes.fromhex(m.group(0).replace('\\x', '')).decode('utf-8', 'backslashreplace'), s)


def infer_ack_addresses(df):
    """MAC acknowledgements carry no addresses: give them those of the acknowledged frame, swapped (the frame just
    before, with the same sequence number and the ACK-request bit set), as recent Wireshark versions do."""
    for i in range(1, len(df)):
        if df.at[i, '_frame_type'] == 2 and df.at[i, 'Source Address'] is None \
                and df.at[i, 'Destination Address'] is None and df.at[i - 1, '_ack_request'] == 1 \
                and df.at[i - 1, '_seq'] == df.at[i, '_seq']:
            df.at[i, 'Source Address'] = df.at[i - 1, 'Destination Address']
            df.at[i, 'Destination Address'] = df.at[i - 1, 'Source Address']


# ------------------------------------------------------------------------------------------------------------ main
def topology_of(path):
    for topo in TOPOLOGIES:
        if topo in path.split(os.sep):
            return topo
    raise ValueError(f'No topology folder (Topology_A/B/C) in {path}')


def main(input_file, tshark_path=None):
    """One capture -> DataFrame with one row per frame."""
    topo = topology_of(input_file)
    devices = TOPOLOGIES[topo]
    name_of = lambda a: devices.get(a, ('Unknown', 'Unknown'))[0]
    type_of = lambda a: devices.get(a, ('Unknown', 'Unknown'))[1]
    prefs = {'wpan.fcs_format': WPAN_FCS_FORMAT,
             'uat:zigbee_pc_keys': f'"{NETWORK_KEYS[topo]}","Normal","{topo}"'}
    packets = pyshark.FileCapture(input_file, tshark_path=tshark_path, override_prefs=prefs)

    rows, dict_mem = [], {}
    for packet in packets:
        try:
            wpan = packet.wpan
            nwk = packet['ZBEE_NWK'] if 'ZBEE_NWK' in packet else None
            src_zb = addr16(nwk.get_field('src')) if nwk is not None else None
            dst_zb = addr16(nwk.get_field('dst')) if nwk is not None else None
            name_zb = name_of(src_zb)   # 'Unknown' when the frame has no NWK header, as in the original CSVs
            try:
                human_cmd = detect_cmd(src_zb, packet, dict_mem, name_zb if nwk is not None else None)
            except Exception:
                human_cmd = None
            try:
                cmd_str = parse_layer_data(unescape_utf8(strip_ansi(str(packet['ZBEE_ZCL'])))) if 'ZBEE_ZCL' in packet else None
            except Exception:
                cmd_str = None
            seq, ack_req = wpan.get_field('seq_no'), wpan.get_field('ack_request')
            rows.append({
                'Packet Number': int(packet.number),
                'Source Address': addr16(wpan.get_field('src16')),
                'Destination Address': addr16(wpan.get_field('dst16')),
                'Source Address ZigBee': src_zb,
                'Device Name ZigBee': name_zb,
                'Device Type ZigBee': type_of(src_zb),
                'Destination Address ZigBee': dst_zb,
                'Device Name ZigBee Destination': name_of(dst_zb) if nwk is not None else None,
                'Device Type ZigBee Destination': type_of(dst_zb) if nwk is not None else None,
                'Human Command': human_cmd,
                'Packet Type': classify_packet(packet),
                'Command String': cmd_str,
                '_frame_type': as_int(wpan.frame_type),
                '_seq': None if seq is None else as_int(seq),
                '_ack_request': None if ack_req is None else as_int(ack_req),
            })
        except AttributeError:
            pass  # frames without an IEEE 802.15.4 layer
    packets.close()

    df = pd.DataFrame(rows)
    if df.empty:
        return pd.DataFrame(columns=COLUMNS)
    df = df.astype({'Source Address': object, 'Destination Address': object})
    df = df.where(df.notna(), None)
    infer_ack_addresses(df)
    df['Device Name'], df['Device Type'] = df['Source Address'].map(name_of), df['Source Address'].map(type_of)
    df['Device Name Destination'] = df['Destination Address'].map(name_of)
    df['Device Type Destination'] = df['Destination Address'].map(type_of)
    return df[COLUMNS]


def output_path(capture):
    root, file = os.path.split(capture)
    ext = '.csv.gz' if topology_of(capture) == 'Topology_C' else '.csv'
    return os.path.join(root, '1-Groundtruth', os.path.splitext(file)[0] + '_groundtruth' + ext)


def process(capture, tshark_path):
    out = output_path(capture)
    os.makedirs(os.path.dirname(out), exist_ok=True)
    df = main(capture, tshark_path)
    df.to_csv(out, index=False)
    return capture, out, len(df)


def find_and_process_pcapng(root_path, tshark_path=None, workers=1, only=None, overwrite=False):
    """Process every capture under root_path (skipping the IP traffic in Extra/) into its 1-Groundtruth folder."""
    captures = []
    for root, _, files in os.walk(root_path):
        if 'Extra' in root.split(os.sep) or '1-Groundtruth' in root:
            continue
        for file in files:
            if file.endswith(('.pcapng', '.pcap')):
                path = os.path.join(root, file)
                if only and only not in path:
                    continue
                if overwrite or not os.path.exists(output_path(path)):
                    captures.append(path)
    captures.sort(key=os.path.getsize, reverse=True)
    print(f'{len(captures)} captures to process')
    with ProcessPoolExecutor(max_workers=workers) as pool:
        for fut in as_completed([pool.submit(process, c, tshark_path) for c in captures]):
            capture, out, n = fut.result()
            print(f'{capture} -> {out} ({n} frames)', flush=True)
    print('All files processed successfully.')


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--root', default=os.path.join(os.path.dirname(os.path.abspath(__file__)), 'Data'))
    ap.add_argument('--tshark', default=None, help='path of the tshark executable (default: from PATH)')
    ap.add_argument('--workers', type=int, default=1)
    ap.add_argument('--only', default=None, help='process only the captures whose path contains this text')
    ap.add_argument('--overwrite', action='store_true')
    a = ap.parse_args()
    find_and_process_pcapng(a.root, a.tshark, a.workers, a.only, a.overwrite)
