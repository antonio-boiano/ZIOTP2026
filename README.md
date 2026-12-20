# ZIOTP2026: A Dataset for Zigbee Traffic Classification

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

ZIOTP2026 is a publicly available dataset of Zigbee network traffic collected in two real smart homes, under three network topologies. It is designed to support research in Zigbee traffic analysis, IoT forensics, device classification, identification, and event detection.

## Overview

Although Zigbee has become widely adopted alongside other wireless personal area network (WPAN) technologies such as Wi-Fi and Bluetooth Low Energy (BLE), the availability of publicly accessible Zigbee traffic datasets remains extremely limited. ZIOTP2026 addresses this gap by providing a comprehensive dataset that:

- Captures device interactions under **active usage conditions** reflecting natural human activity patterns
- Includes traffic from **24 off-the-shelf Zigbee devices** covering **16 device models** (15 models from **7 manufacturers**)
- Explicitly accounts for the impact of **network topology** on Zigbee traffic analysis, with **three topologies in two homes**
- Includes about **308 hours of daily-use traffic** from the second home, for long-term and cross-home studies
- Supports **multi-PAN, multi-topology** Zigbee scenarios

| Topology | Home | Captures | Duration | IEEE 802.15.4 frames | Zigbee (NWK) frames | Size |
|----------|------|----------|----------|----------------------|---------------------|------|
| A | 1 | 44 | 6.9 h | 93,280 | 55,386 | 6.9 MB |
| B | 1 | 47 | 8.6 h | 159,616 | 83,822 | 11.3 MB |
| C | 2 | 39 | 307.5 h | 3,002,748 | 1,909,744 | 161.7 MB |

<p align="center">
  <img src="https://github.com/user-attachments/assets/e457da91-d8bb-45d9-ba6a-c20c70c3addd" width="45%" alt="Topology A" />
  <img src="https://github.com/user-attachments/assets/d487bd24-082b-417c-86db-04a6fbdff8de" width="45%" alt="Topology B" />
</p>
<p align="center">
  <img src="Images/topology_C.png" width="80%" alt="Topology C" />
</p>

### Device List

The dataset includes traffic from commercial Zigbee IoT devices:

| Brand    | Device                 | Type        | Model         | Role | Quantity (A / B / C) | Label | Data Distribution (Home 1 / Home 2) |
|----------|------------------------|-------------|---------------|------|----------------------|-------|-------------------------------------|
| Sonoff   | Temperature Sensor     | Temperature | SNZB-02       | RFD  | 1 / 2 / 2            | A     | 0.23% / 0.34%                       |
| Sonoff   | Motion Sensor          | Motion      | SNZB-03       | RFD  | 2 / 2 / 2            | B     | 0.24% / 0.45%                       |
| Sonoff   | Door Sensor            | Door        | SNZB-04       | RFD  | 2 / 2 / 2            | C     | 0.20% / 0.19%                       |
| Aqara    | Motion Sensor P1       | Motion      | MS-S02        | RFD  | 1 / 1 / 1            | D     | 0.24% / 0.07%                       |
| Aqara    | Door and Window Sensor | Door        | DW-S02D       | RFD  | 2 / 2 / 1            | E     | 0.75% / 0.07%                       |
| Aqara    | Vibration Sensor       | Vibration   | DJT11LM       | RFD  | 1 / 1 / 1            | F     | 0.15% / 0.19%                       |
| Aqara    | Mini Switch            | Button      | WB-R02D       | RFD  | 1 / 1 / 1            | G     | 0.38% / 0.12%                       |
| Tuya     | Smart Socket EU-16A    | Socket      | N/A           | FFD  | 1 / 1 / 1            | H     | 6.10% / 14.12%                      |
| Senckit  | Smart Power Plug       | Socket      | N/A           | FFD  | 2 / 2 / 1            | I     | 12.92% / 14.62%                     |
| Ledvance | Z3 Plug                | Socket      | 4058075208513 | FFD  | 1 / 1 / –            | J     | 2.39% / –                           |
| Ledvance | Smart+ Plug            | Socket      | 4058075729261 | FFD  | 1 / 1 / –            | K     | 1.96% / –                           |
| Ledvance | Smart+ Bulb            | Bulb        | 4058075208391 | FFD  | 1 / 1 / 1            | L     | 5.82% / 11.23%                      |
| Moes     | Bulb                   | Bulb        | GU10          | FFD  | 1 / 1 / –            | M     | 2.99% / –                           |
| Philips  | HueLamp                | Bulb        | LWA019        | FFD  | 3 / 3 / 3            | N     | 8.36% / 18.65%                      |
| Philips  | HueMotion              | Motion      | SML001        | RFD  | 1 / 1 / –            | O     | 0.58% / –                           |
| N/A      | Motion Sensor          | Motion      | N/A           | RFD  | – / – / 1            | Q     | – / 0.30%                           |

*Role*: Full Function Device (FFD, mains-powered router) or Reduced Function Device (RFD, battery-powered end device). *Data Distribution*: share of the Zigbee frames (relayed copies excluded) sent by the devices of each model; the remaining traffic is sent by the PAN Coordinator. The units of topology C are the same physical devices used in topologies A and B (matched by IEEE address). Short addresses, IEEE addresses and ground-truth names of every unit are listed in [`Data/Device_Name.txt`](Data/Device_Name.txt).

## Repository Structure

```
ZIOTP2026/
├── 1_Ground-truth-generation.py    # Script for ground truth extraction
├── Data/
│   ├── Device_Name.txt             # Device names, addresses and network keys
│   ├── Idle/                       # Idle phase traffic (baseline)
│   │   ├── Topology_A/
│   │   └── Topology_B/
│   ├── Physical_Interaction/       # Physical interaction phase traffic
│   │   ├── Topology_A/
│   │   └── Topology_B/
│   ├── Power/                      # Power cycling phase traffic
│   │   ├── Topology_A/
│   │   └── Topology_B/
│   ├── Scenario/                   # Active interaction scenario traffic
│   │   ├── Topology_A/
│   │   └── Topology_B/
│   ├── Web_Interaction/            # Command interaction phase traffic
│   │   ├── Topology_A/
│   │   └── Topology_B/
│   ├── Daily_Use/                  # Daily-use traffic of the second home
│   │   └── Topology_C/
│   └── Extra/                      # IP network traffic capture
├── Images/                         # Topology figures
├── LICENSE
└── README.md
```

### Data Organization

Each data folder contains the capture files of one topology: `.pcapng` files for Topology_A and Topology_B, `.pcap` files for Topology_C. The `1-Groundtruth` subfolders contain the corresponding ground truth files generated by the ground truth extraction script (`.csv`, or `.csv.gz` for Topology_C). The captures of topology C are named after their start time in local time (`YY_MM_DD_hh_mm_ss`), and [`Data/Daily_Use/Topology_C/captures.csv`](Data/Daily_Use/Topology_C/captures.csv) lists their period, start and end time, duration and number of frames.

## Acquisition Setup

<p align="center">
  <img 
    src="https://github.com/user-attachments/assets/2b5ecede-6676-4545-b379-706c53db6717"
    width="600"
    alt="Network Configuration"
  />
</p>

### Hardware Components

| Component | Model | Role |
|-----------|-------|------|
| Router | GL. iNet GL-AR300M16-Ext (OpenWRT) | Isolated LAN creation |
| Gateway | Raspberry Pi 4 Model B (Home Assistant OS) | Smart home hub |
| Zigbee Coordinator | Sonoff EFR32MG21 USB module | PAN Coordinator (PANC) |
| Traffic Sniffer | Texas Instruments CC2531 USB dongle | Packet capture |

### Network Configuration

- **Zigbee Integration**: Zigbee Home Automation (ZHA)
- **PAN Channel**: 11
- **Capture Mode**: Promiscuous mode using `whsniff` tool
- **Capture Layer**: IEEE 802.15.4

### Network Topology

<!-- TODO: Add topology diagrams and descriptions -->
<!-- Include: Device placement, communication paths, FFD/RFD relationships -->

Data acquisition was conducted under two distinct Zigbee network topologies (Topology_A and Topology_B), differing in device placement and communication paths among the PANC, Full Function Devices (FFDs), and Reduced Function Devices (RFDs).

## Acquisition Phases

In the first home (topologies A and B), the following phases were captured:

### 1. Idle Phase
The smart home environment was left inactive for one hour with no user-initiated interactions. This phase captures baseline Zigbee traffic generated by periodic device communications and internal protocol operations. *Repeated three times.*

### 2. Power Cycling Phase
Captures join and leave events. Each mains-powered device was repeatedly disconnected and reconnected to power, collecting traffic related to network association, initialization, and teardown.

### 3. Command Interaction Phase
Zigbee traffic captured while issuing commands through the Home Assistant web interface and mobile application, including device activation, deactivation, and state changes. The IP traffic exchanged in this phase is provided in `Data/Extra/IP-Traffic`.

### 4. Physical Interaction Phase
Traffic generated by direct human interaction with devices (e.g., motion detection, button presses, door opening, vibration).

### 5. Active Interaction Phase
Zigbee traffic collected during natural day-to-day household activity, combining user commands, sensor activations, and routine events.

In the second home (topology C):

### 6. Daily Use Phase
The devices were captured during their daily operation over five weeks, in 39 non-continuous capture sessions, for a total of about 308 hours.

## Ground Truth Extraction

Because Zigbee traffic is encrypted, device identity and application-layer payloads are not directly observable. The ground truth extraction process addresses this challenge through the following methodology:

### Key Recovery Process

1. **Device Isolation**: Each device was individually reset and paired with the PAN Coordinator while traffic was captured
2. **Transport Key Extraction**: During the pairing process, the Zigbee transport key was recovered because it is encrypted using a publicly known default trust center link key
3. **Traffic Decryption**: Wireshark was used to associate packets with device identities, device types, and interaction events

> **Note**: Transport keys were extracted **solely for labeling and validation purposes**. All subsequent machine-learning analysis was conducted only on encrypted traffic, without using decrypted payloads.

### Ground Truth Generation Script

The [`1_Ground-truth-generation.py`](1_Ground-truth-generation.py) script processes the capture files and generates ground truth files with the following information:

**Key Features:**
- Parses IEEE 802.15.4 and Zigbee protocol layers using `pyshark`
- Decrypts the traffic with the network key of each topology and reads the frame check sequence as a standard ITU-T CRC-16; both settings are passed to TShark explicitly, so the output does not depend on the local Wireshark preferences
- Maps device addresses to human-readable device names and types (Topology_A, Topology_B and Topology_C mappings, including the addresses taken after a rejoin)
- Classifies packets and detects human-initiated commands
- Outputs structured files with packet-level annotations

**Generated Ground Truth Fields:**
| Field | Description |
|-------|-------------|
| Packet Number | Sequential packet identifier |
| Device Name/Type | Source device name and category |
| Source/Destination Address | WPAN layer addresses |
| Device Name/Type ZigBee | Zigbee NWK layer device info |
| Human Command | Flag indicating human-initiated commands (1/0) |
| Packet Type | Classified packet type (e.g., beacon, zdp, Ack) |
| Command String | Parsed ZCL command details |

**Usage:**
```bash
# Process every capture under Data/ (TShark is taken from the PATH)
python 1_Ground-truth-generation.py --workers 4 --overwrite

# Only one topology, with an explicit TShark path
python 1_Ground-truth-generation.py --only Topology_C --tshark "D:\Wireshark\tshark.exe"
```

> **Important**: The script requires [Wireshark/TShark](https://www.wireshark.org/) to be installed.

## Usage

### Requirements

- Python 3.x
- pyshark
- pandas
- Wireshark/TShark

### Installation

```bash
pip install pyshark pandas
```

### Loading the Dataset

```python
import pandas as pd

# Load a ground truth file
df = pd.read_csv('Data/Physical_Interaction/Topology_A/1-Groundtruth/physicalInteraction1_groundtruth.csv')

# Filter for human-initiated commands
human_commands = df[df['Human Command'] == 1]

# Topology C ground truth files are gzip-compressed
df_c = pd.read_csv('Data/Daily_Use/Topology_C/1-Groundtruth/26_02_03_09_17_03_groundtruth.csv.gz')
```

To inspect the decrypted traffic in Wireshark, add the network key of the topology (listed in [`Data/Device_Name.txt`](Data/Device_Name.txt)) under *Preferences > Protocols > ZigBee > Pre-configured Keys*.

## Citation

If you use this dataset in your research, please cite:

```bibtex
@dataset{ZIOTP2026,
  title={ZIOTP2026: A Dataset for Zigbee Traffic Classification},
  year={2026},
  note={Available at: https://github.com/antonio-boiano/ZIOTP2026}
}
```

## License

This project is licensed under the Apache License 2.0 - see the [LICENSE](LICENSE) file for details.

## Contact

For questions or issues related to this dataset, please open an issue in this repository.
