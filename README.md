# libpcap-traffic-mirroring

<img src="readme-cover.jpeg">

## Overview
`libpcap-traffic-mirroring` is a lightweight Layer‑2 traffic mirroring tool written in C, built on top of **libpcap** and **raw AF_PACKET sockets**. It captures packets from one network interface, rewrites Ethernet headers, and forwards the traffic in near real‑time to another interface for monitoring or analysis purposes.

The project is designed for **low latency**, **transparency**, and **simplicity**, without relying on kernel‑level mirroring mechanisms such as SPAN, TC, or Netfilter.

Typical use cases include:
- Feeding IDS/IPS or NDR sensors
- Passive traffic monitoring
- TAP replacement in lab or production environments
- Network forensics and packet analysis pipelines

---

## Features
- Layer‑2 Ethernet mirroring (no IP involvement)
- Uses `libpcap` for packet capture
- Uses raw `AF_PACKET` sockets for transmission
- Full packet payload preservation
- Ethernet source and destination MAC rewriting
- Promiscuous capture mode
- Immediate mode capture for low latency
- Graceful shutdown via signals
- Minimal dependencies and build process

---

## Architecture

### Packet Flow

1. **Ingress Capture**  
   Packets are captured from the ingress interface using `libpcap` in promiscuous and immediate mode.

2. **Ethernet Header Rewrite**  
   For each captured packet:
   - Destination MAC is replaced with the configured monitor MAC
   - Source MAC is replaced with the MAC address of the mirror interface
   - EtherType and payload remain untouched

3. **Raw Transmission**  
   The modified Ethernet frame is sent via a raw `AF_PACKET` socket bound directly to the mirror interface.

This design ensures full transparency at Layer‑2 while avoiding higher‑layer side effects.

---

## Supported Platforms
- **Ubuntu 22.04 (Jammy Jellyfish)**
- **Ubuntu 24.04 (Noble Numbat)**

Root privileges are required.

---

## Requirements

- Linux kernel with AF_PACKET support
- Root privileges
- `libpcap-dev`
- `build-essential`

---

## Installation

A helper script is provided to prepare the environment.

```bash
sudo bash preper.sh
```

This script will:
- Verify root privileges
- Validate the OS version
- Install required packages

---

## Build

Compile the project using `gcc`:

```bash
gcc libpcap-traffic-mirroring.c -lpcap -o libpcap-traffic-mirroring
```

---

## Usage

```bash
sudo ./libpcap-traffic-mirroring <ingress_iface> <mirror_iface> <monitor_mac>
```

### Parameters
- `<ingress_iface>` : Interface used to capture traffic (e.g. `ens33`)
- `<mirror_iface>`  : Interface used to transmit mirrored traffic (e.g. `ens34`)
- `<monitor_mac>`   : Destination MAC address of the monitoring system

### Example

```bash
sudo ./libpcap-traffic-mirroring ens33 ens34 00:11:22:33:44:55
```

---

## Network Interface Notes

It is recommended to increase the MTU of the mirror interface to reduce packet drops, especially under high throughput:

```bash
ip link set ens34 mtu 9000
```

---

## Signal Handling

The application supports graceful shutdown using:
- `SIGINT` (Ctrl+C)
- `SIGTERM`

All sockets and resources are properly released.

---

## Security Considerations

- Must be executed as **root**
- Uses raw sockets and promiscuous capture
- Intended for trusted environments
- Ensure mirrored traffic does not violate privacy or compliance requirements

---

## Limitations

- No packet buffering or retry logic
- No statistics or counters (drops, throughput)
- Single-threaded design
- No VLAN tag manipulation (tags are preserved as-is if present)

---

## Possible Enhancements

- Packet drop and throughput statistics
- Multi-threaded capture and transmission
- Support for BPF filters
- Daemon mode
- Integration with high-performance frameworks (XDP, DPDK, netmap)


---

## License

This Project Project is licensed under the GNU General Public License v3.0 (GPL‑3.0).

You are free to use, modify, and distribute this software, provided that:
- All redistributions must include the same license and attribution.
- Any derivative work must be released under GPL‑3.0 as well.
- There is no warranty; this software is provided “as is”.

For full license terms, see: [https://www.gnu.org/licenses/gpl-3.0.txt](https://www.gnu.org/licenses/gpl-3.0.txt)

---

## Author Notes
This script is part of the **Homayouni.info Infrastructure Toolkit**, a collection of deployment and observability automation utilities designed for reliability and minimal user intervention.

**This project was initially developed as a personal initiative. Before using it in a production environment, it is strongly recommended to carefully review the overall architecture, execution model, and integration approach, and to validate that they meet your operational, security, and reliability requirements.**

---

## Credits
- **Solution design & algorithms** – *Iman Homayouni*  
- **Documentation** – *ChatGPT (OpenAI)*  
© 2025 Homayouni.info
