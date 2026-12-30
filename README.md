
## Overview

This project demonstrates **ARP (Address Resolution Protocol) Poisoning** using Python and Scapy.

ARP Poisoning is a network attack in which an attacker sends falsified ARP messages to associate their MAC address with another device's IP address. This can cause devices on a local network to send traffic to the wrong destination.

The purpose of this project is to understand how ARP works, how ARP tables can be manipulated, and how this type of network attack can affect communication between devices.


## Technologies Used

- **Python** – Programming language.
- **Scapy** – Python library for crafting, sending, and analyzing network packets.
- **ARP** – Protocol used for IP-to-MAC address resolution.
- **Ethernet** – Local network communication technology.

## How It Works

1. A device needs to communicate with another device on the local network.
2. It uses ARP to discover the MAC address associated with the destination IP address.
3. ARP Poisoning involves sending falsified ARP information.
4. The receiving device may incorrectly associate an IP address with the wrong MAC address.

## Requirements

- Python 3
- Scapy
- A controlled network lab environment.

## Disclaimer

Only use it in isolated lab environments or networks where you have explicit authorization. Unauthorized network manipulation can disrupt network communication and compromise security.

