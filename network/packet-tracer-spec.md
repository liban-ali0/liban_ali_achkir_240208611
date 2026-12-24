# Packet Tracer Build Sheet: Segmented SmartCity IT/OT Topology

Plan Task 6.3, brief Task 1.D and the "Kali/Packet Tracer Network Profiling" constraint. The
student builds the `.pkt` file from this sheet in Cisco Packet Tracer 8.2 and takes the
screenshots of section 9. The model has the same zones, subnets, addresses and flow table as the
Linux namespace lab (`network/netns-up.sh`, `network/nftables-hardened.nft`), so a rule in one
can be pointed to in the other.

Status: Packet Tracer could not be run where this sheet was written. The commands are standard
IOS 15 syntax. Packet Tracer implements a subset of IOS; where a command is known or suspected to
be missing in Packet Tracer, a fallback is given and marked **PT note**. If Packet Tracer rejects
any other line, skip it, write it down, and report it as a limit of the simulator.

## 1. Mapping to the namespace lab

| Zone | VLAN | Subnet | Gateway (SC-RTR) | Namespace lab | Hosts |
|---|---|---|---|---|---|
| WAN (public) | none (separate switch) | 10.50.0.0/24 | 10.50.0.1 on G0/0 | bridge `sc-wan`, `rt-wan` | PC-KALI .50, PC-HOST .254, WR-RES .60 |
| DMZ / IT | 10 | 10.50.10.0/24 | 10.50.10.1 on G0/1.10 | `sc-dmz`, `rt-dmz` | SRV-BANKING .2 |
| Safety | 20 | 10.50.20.0/24 | 10.50.20.1 on G0/1.20 | `sc-safety`, `rt-safety` | SRV-EMERGENCY .2, PC-OFFICER .9 |
| Sandbox | 30 | 10.50.30.0/24 | 10.50.30.1 on G0/1.30 | `sc-sandbox`, `rt-sandbox` | SRV-CRYPTO .2 |
| OT | 40 | 10.50.40.0/24 | 10.50.40.1 on G0/2 | `sc-ot`, `rt-ot` | SRV-CITY .2 |
| Mgmt | 50 | 10.50.50.0/24 | 10.50.50.1 on G0/1.50 | `sc-mgmt`, `rt-mgmt` | SRV-MONITOR .2 |
| Switch management | 99 | 10.50.99.0/24 | none (not routed) | none | SVIs of the three switches |
| Unused ports | 998 | none | none | none | parked, shut down |
| Trunk native | 999 | none | none | none | carries no host |

Design decision. All inter-zone routing, the access lists and the QoS policy sit on one router,
SC-RTR, exactly as they sit on the one namespace `sc-router`. The multilayer switch DSW1 is the
distribution layer: it carries the VLANs on trunks, enforces the Layer 2 protections and holds the
management SVI. It does not route between the zone VLANs (`no ip routing`), so there is no second
path around the access lists. The OT VLAN reaches the router on its own physical interface G0/2:
that makes "the OT-facing interface" a real port to which the output service policy is attached.

## 2. Devices

| Name | Packet Tracer model | Role |
|---|---|---|
| SC-RTR | Router 2911 | Zone router and firewall: sub-interfaces, ACLs, LLQ. Equivalent of `sc-router`. |
| DSW1 | Multilayer switch 3560-24PS | Distribution: trunks, VLAN database, management SVI, Layer 2 protections. (A 3650-24PS also works; in Packet Tracer it must first be given a power supply module on its Physical tab, and its ports are named G1/0/x.) |
| ASW-IT | Switch 2960-24TT | Access for DMZ (10), Sandbox (30), Mgmt (50) |
| ASW-OT | Switch 2960-24TT | Access for Safety (20), OT (40) |
| WAN-SW | Switch 2960-24TT | The public WAN segment (plays the bridge `sc-wan` / the ISP access network) |
| WR-RES | Wireless router WRT300N | Resident Wi-Fi with WPA2-PSK; its Internet port is on the WAN segment and it translates the residents' addresses (NAT) |
| SRV-BANKING, SRV-CRYPTO, SRV-CITY, SRV-EMERGENCY, SRV-MONITOR | Server-PT | The five services |
| PC-OFFICER | PC-PT | Officer station in the Safety LAN |
| PC-KALI | PC-PT (label "Kali attacker") | Attacker on the WAN |
| PC-HOST | PC-PT | Wired legitimate client on the WAN |
| LAPTOP-RES | Laptop-PT with the WPC300N wireless module | Resident on Wi-Fi |
| PHONE-RES | Smartphone-PT | Resident on Wi-Fi |
| ISP (optional, cosmetic) | Cloud-PT | Drawn next to WAN-SW with a note "public WAN"; carries no configuration |

## 3. Cabling

Copper straight-through for host to switch and switch to router; copper cross-over between
switches (Packet Tracer's automatic cable choice is fine).

| From | Port | To | Port | Mode |
|---|---|---|---|---|
| SC-RTR | G0/0 | WAN-SW | G0/1 | routed, WAN |
| SC-RTR | G0/1 | DSW1 | G0/1 | 802.1Q trunk, VLANs 10, 20, 30, 50 |
| SC-RTR | G0/2 | DSW1 | G0/2 | access VLAN 40 (routed link of the OT zone) |
| DSW1 | Fa0/1 | ASW-IT | G0/1 | trunk, VLANs 10, 30, 50, 99 |
| DSW1 | Fa0/2 | ASW-OT | G0/1 | trunk, VLANs 20, 40, 99 |
| ASW-IT | Fa0/1 | SRV-BANKING | Fa0 | access VLAN 10 |
| ASW-IT | Fa0/2 | SRV-CRYPTO | Fa0 | access VLAN 30 |
| ASW-IT | Fa0/3 | SRV-MONITOR | Fa0 | access VLAN 50 |
| ASW-OT | Fa0/1 | SRV-EMERGENCY | Fa0 | access VLAN 20 |
| ASW-OT | Fa0/2 | PC-OFFICER | Fa0 | access VLAN 20 |
| ASW-OT | Fa0/3 | SRV-CITY | Fa0 | access VLAN 40 |
| WAN-SW | Fa0/1 | PC-KALI | Fa0 | access VLAN 1 |
| WAN-SW | Fa0/2 | PC-HOST | Fa0 | access VLAN 1 |
| WAN-SW | Fa0/3 | WR-RES | Internet | access VLAN 1 |
| LAPTOP-RES, PHONE-RES | wireless | WR-RES | SSID `SmartCity-Residents` | WPA2-PSK |

## 4. Host addressing (Desktop, IP Configuration, static)

| Host | Address | Mask | Gateway |
|---|---|---|---|
| SRV-BANKING | 10.50.10.2 | 255.255.255.0 | 10.50.10.1 |
| SRV-EMERGENCY | 10.50.20.2 | 255.255.255.0 | 10.50.20.1 |
| PC-OFFICER | 10.50.20.9 | 255.255.255.0 | 10.50.20.1 |
| SRV-CRYPTO | 10.50.30.2 | 255.255.255.0 | 10.50.30.1 |
| SRV-CITY | 10.50.40.2 | 255.255.255.0 | 10.50.40.1 |
| SRV-MONITOR | 10.50.50.2 | 255.255.255.0 | 10.50.50.1 |
| PC-KALI | 10.50.0.50 | 255.255.255.0 | 10.50.0.1 |
| PC-HOST | 10.50.0.254 | 255.255.255.0 | 10.50.0.1 |
| WR-RES, Internet side | 10.50.0.60 | 255.255.255.0 | 10.50.0.1 |
| LAPTOP-RES, PHONE-RES | DHCP from WR-RES (192.168.0.x) | | 192.168.0.1 |

Servers, Services tab: on SRV-BANKING leave HTTPS on and switch HTTP, FTP, DNS, TFTP, EMAIL off.
On the other four servers switch every service off.

**PT note (ports).** A Server-PT cannot listen on 8443, 9100, 9443, 9444, 9543, 9700 or 9701; it
offers HTTPS only on 443. The access lists below use the real port numbers, and the verification
of section 9 uses Complex PDUs with those destination ports, for which no listening service is
needed: the access list decides before the packet reaches the server. For a browser demonstration
only, one extra line marked `PT-ONLY` opens 443 to SRV-BANKING.

## 5. Paste-ready configuration

Paste each block in the CLI tab of the device, from the `enable` prompt.

### 5.1 WAN-SW (2960)

```
enable
configure terminal
hostname WAN-SW
no ip domain-lookup
interface range fa0/1 - 3
 switchport mode access
 spanning-tree portfast
 spanning-tree bpduguard enable
 switchport port-security
 switchport port-security maximum 2
 switchport port-security mac-address sticky
 switchport port-security violation restrict
 storm-control broadcast level 5
interface g0/1
 description to SC-RTR G0/0
interface range fa0/4 - 24, g0/2
 shutdown
end
write memory
```

### 5.2 ASW-IT (2960)

```
enable
configure terminal
hostname ASW-IT
no ip domain-lookup
vlan 10
 name DMZ
vlan 30
 name SANDBOX
vlan 50
 name MGMT
vlan 99
 name SWITCH-MGMT
vlan 998
 name PARKED
vlan 999
 name NATIVE-UNUSED
interface fa0/1
 description SRV-BANKING
 switchport mode access
 switchport access vlan 10
interface fa0/2
 description SRV-CRYPTO
 switchport mode access
 switchport access vlan 30
interface fa0/3
 description SRV-MONITOR
 switchport mode access
 switchport access vlan 50
interface range fa0/1 - 3
 switchport nonegotiate
 spanning-tree portfast
 spanning-tree bpduguard enable
 switchport port-security
 switchport port-security maximum 1
 switchport port-security mac-address sticky
 switchport port-security violation shutdown
 storm-control broadcast level 5
interface g0/1
 description trunk to DSW1 Fa0/1
 switchport mode trunk
 switchport trunk native vlan 999
 switchport trunk allowed vlan 10,30,50,99
 switchport nonegotiate
interface range fa0/4 - 24, g0/2
 switchport mode access
 switchport access vlan 998
 shutdown
interface vlan 99
 ip address 10.50.99.3 255.255.255.0
 no shutdown
ip dhcp snooping
ip dhcp snooping vlan 10,30,50
interface g0/1
 ip dhcp snooping trust
end
write memory
```

### 5.3 ASW-OT (2960)

```
enable
configure terminal
hostname ASW-OT
no ip domain-lookup
vlan 20
 name SAFETY
vlan 40
 name OT
vlan 99
 name SWITCH-MGMT
vlan 998
 name PARKED
vlan 999
 name NATIVE-UNUSED
interface fa0/1
 description SRV-EMERGENCY
 switchport mode access
 switchport access vlan 20
interface fa0/2
 description PC-OFFICER
 switchport mode access
 switchport access vlan 20
interface fa0/3
 description SRV-CITY
 switchport mode access
 switchport access vlan 40
interface range fa0/1 - 3
 switchport nonegotiate
 spanning-tree portfast
 spanning-tree bpduguard enable
 switchport port-security
 switchport port-security maximum 1
 switchport port-security mac-address sticky
 switchport port-security violation shutdown
 storm-control broadcast level 5
interface g0/1
 description trunk to DSW1 Fa0/2
 switchport mode trunk
 switchport trunk native vlan 999
 switchport trunk allowed vlan 20,40,99
 switchport nonegotiate
interface range fa0/4 - 24, g0/2
 switchport mode access
 switchport access vlan 998
 shutdown
interface vlan 99
 ip address 10.50.99.4 255.255.255.0
 no shutdown
ip dhcp snooping
ip dhcp snooping vlan 20,40
interface g0/1
 ip dhcp snooping trust
end
write memory
```

### 5.4 DSW1 (3560-24PS)

```
enable
configure terminal
hostname DSW1
no ip domain-lookup
no ip routing
vlan 10
 name DMZ
vlan 20
 name SAFETY
vlan 30
 name SANDBOX
vlan 40
 name OT
vlan 50
 name MGMT
vlan 99
 name SWITCH-MGMT
vlan 998
 name PARKED
vlan 999
 name NATIVE-UNUSED
interface g0/1
 description trunk to SC-RTR G0/1 (zones 10 20 30 50)
 switchport trunk encapsulation dot1q
 switchport mode trunk
 switchport trunk native vlan 999
 switchport trunk allowed vlan 10,20,30,50
 switchport nonegotiate
interface g0/2
 description OT link to SC-RTR G0/2
 switchport mode access
 switchport access vlan 40
 switchport nonegotiate
 spanning-tree portfast
interface fa0/1
 description trunk to ASW-IT G0/1
 switchport trunk encapsulation dot1q
 switchport mode trunk
 switchport trunk native vlan 999
 switchport trunk allowed vlan 10,30,50,99
 switchport nonegotiate
interface fa0/2
 description trunk to ASW-OT G0/1
 switchport trunk encapsulation dot1q
 switchport mode trunk
 switchport trunk native vlan 999
 switchport trunk allowed vlan 20,40,99
 switchport nonegotiate
interface range fa0/3 - 24
 switchport mode access
 switchport access vlan 998
 shutdown
interface vlan 99
 description switch management SVI (not routed to any zone)
 ip address 10.50.99.2 255.255.255.0
 no shutdown
spanning-tree mode rapid-pvst
spanning-tree vlan 10,20,30,40,50,99 root primary
ip dhcp snooping
ip dhcp snooping vlan 10,20,30,40,50
interface range g0/1 - 2
 ip dhcp snooping trust
end
write memory
```

`no ip routing` is the point of this block: the multilayer switch could route between the VLANs
with one SVI each, and that would bypass every access list on SC-RTR. The only SVI is VLAN 99.

### 5.5 SC-RTR (2911): interfaces

```
enable
configure terminal
hostname SC-RTR
no ip domain-lookup
no ip source-route
interface g0/0
 description WAN (sc-wan)
 ip address 10.50.0.1 255.255.255.0
 no ip redirects
 no ip unreachables
 no ip proxy-arp
 no shutdown
interface g0/1
 description trunk to DSW1 G0/1
 no ip address
 no shutdown
interface g0/1.10
 description DMZ (banking)
 encapsulation dot1Q 10
 ip address 10.50.10.1 255.255.255.0
interface g0/1.20
 description SAFETY (emergency, officers)
 encapsulation dot1Q 20
 ip address 10.50.20.1 255.255.255.0
interface g0/1.30
 description SANDBOX (crypto)
 encapsulation dot1Q 30
 ip address 10.50.30.1 255.255.255.0
interface g0/1.50
 description MGMT (monitor)
 encapsulation dot1Q 50
 ip address 10.50.50.1 255.255.255.0
interface g0/1.999
 description native VLAN, carries nothing
 encapsulation dot1Q 999 native
interface g0/2
 description OT (city) - the OT-facing interface
 ip address 10.50.40.1 255.255.255.0
 bandwidth 50000
 no shutdown
end
```

`bandwidth 50000` (kbit/s) tells the queuing policy the link rate; it matches the 50 Mbit/s the
namespace lab shapes to.

### 5.6 SC-RTR: access lists (the flow table of spec 5.1)

One inbound list per zone interface. A packet is checked when it enters the router, against the
list of the zone it comes from, so a list also fixes the source subnet (anti-spoofing). IOS
access lists are stateless: the reply direction of each TCP flow is a separate line with the
keyword `established` (ACK or RST set). Flow numbers F1 to F8 are those of
`nftables-hardened.nft`.

```
configure terminal
ip access-list extended WAN-IN
 remark F1 WAN -> banking 8443 (resident and merchant API)
 permit tcp 10.50.0.0 0.0.0.255 host 10.50.10.2 eq 8443
 remark PT-ONLY browser demo, a Server-PT serves HTTPS on 443 only
 permit tcp 10.50.0.0 0.0.0.255 host 10.50.10.2 eq 443
 remark ping the gateway
 permit icmp 10.50.0.0 0.0.0.255 host 10.50.0.1 echo
 remark everything else from the WAN, counted
 deny ip any any log

ip access-list extended DMZ-IN
 remark replies of F1 to WAN clients
 permit tcp host 10.50.10.2 eq 8443 10.50.0.0 0.0.0.255 established
 remark PT-ONLY replies of the browser demo
 permit tcp host 10.50.10.2 eq 443 10.50.0.0 0.0.0.255 established
 remark F2 banking -> crypto 9100
 permit tcp host 10.50.10.2 host 10.50.30.2 eq 9100
 remark F3 banking -> city 9443 (signed actuation commands)
 permit tcp host 10.50.10.2 host 10.50.40.2 eq 9443
 remark F7 metrics to monitor
 permit udp host 10.50.10.2 host 10.50.50.2 eq 9700
 permit icmp 10.50.10.0 0.0.0.255 host 10.50.10.1 echo
 deny ip any any log

ip access-list extended SAFETY-IN
 remark F4 emergency -> city 9444 (Emergency Override, streetlights)
 permit tcp host 10.50.20.2 host 10.50.40.2 eq 9444
 remark F7 metrics to monitor (the service, and the probe on the officer station)
 permit udp host 10.50.20.2 host 10.50.50.2 eq 9700
 permit udp host 10.50.20.9 host 10.50.50.2 eq 9700
 permit icmp 10.50.20.0 0.0.0.255 host 10.50.20.1 echo
 remark F6 officer -> emergency 9543 stays inside VLAN 20 and never reaches this list
 deny ip any any log

ip access-list extended SANDBOX-IN
 remark replies of F2 to banking: the only TCP the sandbox may send
 permit tcp host 10.50.30.2 eq 9100 host 10.50.10.2 established
 remark F7 metrics to monitor
 permit udp host 10.50.30.2 host 10.50.50.2 eq 9700
 permit icmp 10.50.30.0 0.0.0.255 host 10.50.30.1 echo
 remark EXPLICIT: sandbox may never reach OT (constraint 3), counted and logged
 deny ip 10.50.30.0 0.0.0.255 10.50.40.0 0.0.0.255 log
 deny ip any any log

ip access-list extended OT-IN
 remark replies of F3, F4, F5
 permit tcp host 10.50.40.2 eq 9443 host 10.50.10.2 established
 permit tcp host 10.50.40.2 eq 9444 host 10.50.20.2 established
 permit tcp host 10.50.40.2 eq 9444 host 10.50.50.2 established
 remark F8 city -> monitor 9701 (signed audit checkpoints)
 permit tcp host 10.50.40.2 host 10.50.50.2 eq 9701
 remark F7 metrics to monitor
 permit udp host 10.50.40.2 host 10.50.50.2 eq 9700
 permit icmp 10.50.40.0 0.0.0.255 host 10.50.40.1 echo
 deny ip any any log

ip access-list extended MGMT-IN
 remark F5 monitor -> city 9444 (telemetry reads)
 permit tcp host 10.50.50.2 host 10.50.40.2 eq 9444
 remark replies of F8
 permit tcp host 10.50.50.2 eq 9701 host 10.50.40.2 established
 permit icmp 10.50.50.0 0.0.0.255 host 10.50.50.1 echo
 deny ip any any log

interface g0/0
 ip access-group WAN-IN in
interface g0/1.10
 ip access-group DMZ-IN in
interface g0/1.20
 ip access-group SAFETY-IN in
interface g0/1.30
 ip access-group SANDBOX-IN in
interface g0/2
 ip access-group OT-IN in
interface g0/1.50
 ip access-group MGMT-IN in
end
write memory
```

**PT note (log).** If Packet Tracer rejects the keyword `log`, enter the same lines without it.
The proof in Packet Tracer is the match counter that `show access-lists` prints after each line,
which works without `log`.

Flow table to access-list line, for the report:

| Flow | nftables rule (comment) | IOS line |
|---|---|---|
| F1 WAN -> banking 8443 | `F1 WAN -> banking 8443` in `forward` and `wan_8443` | WAN-IN `permit tcp 10.50.0.0 0.0.0.255 host 10.50.10.2 eq 8443`; reply in DMZ-IN |
| F2 banking -> crypto 9100 | `F2 ...` | DMZ-IN `permit tcp host 10.50.10.2 host 10.50.30.2 eq 9100`; reply in SANDBOX-IN |
| F3 banking -> city 9443 | `F3 ...` | DMZ-IN `permit tcp host 10.50.10.2 host 10.50.40.2 eq 9443`; reply in OT-IN |
| F4 emergency -> city 9444 | `F4 ...` | SAFETY-IN `permit tcp host 10.50.20.2 host 10.50.40.2 eq 9444`; reply in OT-IN |
| F5 monitor -> city 9444 | `F5 ...` | MGMT-IN `permit tcp host 10.50.50.2 host 10.50.40.2 eq 9444`; reply in OT-IN |
| F6 Safety LAN -> emergency 9543 | `F6 ...` (counter stays 0) | none: same VLAN, switched by ASW-OT |
| F7 all -> monitor 9700/udp | `F7 ...` | one `permit udp host <service> host 10.50.50.2 eq 9700` in DMZ-IN, SAFETY-IN (also for the probe station 10.50.20.9), SANDBOX-IN, OT-IN |
| F8 city -> monitor 9701 | `F8 ...` | OT-IN `permit tcp host 10.50.40.2 host 10.50.50.2 eq 9701`; reply in MGMT-IN |
| sandbox -> OT, explicit | `log_drop_sandbox_ot`, counter `cnt_drop_sandbox_ot` | SANDBOX-IN `deny ip 10.50.30.0 0.0.0.255 10.50.40.0 0.0.0.255 log` |
| WAN -> anything else | `log_drop_wan`, counter `cnt_drop_wan` | WAN-IN `deny ip any any log` |

What the stateless lists do not give, and nftables does: `established` trusts the ACK bit of a
single packet, so a forged ACK segment from the city's address and port would pass OT-IN (it
cannot open a connection, but it reaches the host). The namespace router tracks connections and
drops such a packet as invalid. Section 5.8 gives the stateful equivalent in IOS.

### 5.7 SC-RTR: QoS on the OT-facing interface

Low-latency queuing: the override and telemetry channel (tcp 9444) and the officer channel
(tcp 9543) get the strict-priority queue, the normal actuation channel (tcp 9443) a guaranteed
share, the rest fair queuing. Same three bands as `network/tc-qos.sh`.

```
configure terminal
ip access-list extended QOS-PRIORITY
 remark emergency override, telemetry (9444) and officer requests (9543), both directions
 permit tcp any any eq 9444
 permit tcp any eq 9444 any
 permit tcp any any eq 9543
 permit tcp any eq 9543 any
ip access-list extended QOS-ACTUATION
 remark payment-driven actuation commands (9443), both directions
 permit tcp any any eq 9443
 permit tcp any eq 9443 any
class-map match-any CM-PRIORITY
 match access-group name QOS-PRIORITY
class-map match-any CM-ACTUATION
 match access-group name QOS-ACTUATION
policy-map PM-OT-OUT
 class CM-PRIORITY
  priority 2000
 class CM-ACTUATION
  bandwidth 10000
 class class-default
  fair-queue
interface g0/2
 service-policy output PM-OT-OUT
end
write memory
show policy-map interface g0/2
```

`priority 2000` reserves 2 Mbit/s with strict priority (and polices the class to it under
congestion, so the priority class cannot starve the others); `bandwidth 10000` guarantees
10 Mbit/s to actuation. Both together are well below 75 % of the 50 Mbit/s interface bandwidth,
the default limit for reservations.

**PT note (QoS).** If `fair-queue` under `class-default` is rejected, leave `class-default`
empty. `show policy-map interface g0/2` prints packets matched per class: that is the evidence.
Replies from the city to the Safety and Mgmt zones leave on sub-interfaces of G0/1. On real IOS a
policy on a sub-interface needs a parent shaper (`policy-map PM-SHAPE` / `class class-default` /
`shape average 50000000` / `service-policy PM-OT-OUT`, applied with `service-policy output
PM-SHAPE` on G0/1.20). Packet Tracer does not offer `shape`, so the model applies the policy on
G0/2 only and the report says so.

### 5.8 Optional: stateful zone-based firewall for WAN to DMZ

The access lists of 5.6 are the variant to build and screenshot. This block is the stateful
equivalent for the public boundary, for the report's discussion or for a second `.pkt` file. It
needs the security technology package on the 2911:

```
configure terminal
license boot module c2900 technology-package securityk9
end
write memory
reload
```

After the reload:

```
configure terminal
ip access-list extended ZBF-WAN-DMZ
 permit tcp 10.50.0.0 0.0.0.255 host 10.50.10.2 eq 8443
class-map type inspect match-all CM-WAN-DMZ
 match access-group name ZBF-WAN-DMZ
policy-map type inspect PM-WAN-DMZ
 class type inspect CM-WAN-DMZ
  inspect
 class class-default
  drop log
zone security WAN
zone security DMZ
zone-pair security ZP-WAN-DMZ source WAN destination DMZ
 service-policy type inspect PM-WAN-DMZ
interface g0/0
 zone-member security WAN
interface g0/1.10
 zone-member security DMZ
end
```

Rule of the zone-based firewall: an interface that is a zone member exchanges no traffic with an
interface that is in no zone. If this block is used, every zone interface must become a zone
member and every row of the flow table needs its own zone pair built in the same way (DMZ to
SANDBOX, DMZ to OT, SAFETY to OT, MGMT to OT, OT to MGMT, and each zone to MGMT for udp 9700).
No pair has the sandbox as source towards OT, which is the default-deny of constraint 3. An
ASA 5506-X between WAN-SW and SC-RTR would do the same job with security levels; the single
router keeps the model identical to the namespace lab.

Real hardware only, not in Packet Tracer: `ip tcp intercept` or a policer on new connections
(`class-map` matching SYN, `police`) is the IOS counterpart of the SYN limits in the `wan_8443`
chain; `ip verify unicast source reachable-via rx` on each interface is the counterpart of the
anti-spoofing chain; `ip arp inspection vlan ...` on the switches completes DHCP snooping.

### 5.9 WR-RES (WRT300N), GUI tab

| Page | Setting | Value |
|---|---|---|
| Setup, Internet Setup | Internet Connection Type | Static IP |
| | Internet IP Address / Mask / Default Gateway | 10.50.0.60 / 255.255.255.0 / 10.50.0.1 |
| Setup, Network Setup | Router IP, DHCP | 192.168.0.1 / 255.255.255.0, DHCP enabled, 192.168.0.100, 20 users |
| Wireless, Basic | Network Name (SSID) | SmartCity-Residents |
| Wireless, Wireless Security | Security Mode | WPA2 Personal |
| | Encryption / Passphrase | AES / a passphrase of 16 or more characters (write it in the report as "set", not its value) |
| Administration, Management | Router password | changed from the default; Remote Management disabled |

Save Settings on every page. LAPTOP-RES: Physical tab, power off, replace the wired module by
WPC300N, power on; Desktop, PC Wireless, Connect, choose the SSID, enter the passphrase.
PHONE-RES: Config, Wireless0, SSID `SmartCity-Residents`, Authentication WPA2-PSK, the
passphrase. Both get a 192.168.0.x address; towards the WAN they appear as 10.50.0.60, which is
inside the source range WAN-IN permits.

## 6. Layer 2 protections and what each one is for

| Control (where configured) | Attack it answers | Lines |
|---|---|---|
| Port security, sticky MAC, maximum 1 (access ports of ASW-IT, ASW-OT; maximum 2, restrict on WAN-SW) | MAC flooding of the CAM table to force flooding and sniff; a rogue device plugged into a server port | `switchport port-security ...` |
| BPDU guard with PortFast (all access ports) | A host announcing itself as spanning-tree root to pull traffic through itself | `spanning-tree bpduguard enable` |
| Root bridge fixed on DSW1 | Same, at the distribution layer | `spanning-tree vlan ... root primary` |
| DTP off, native VLAN 999 unused, allowed-VLAN lists on trunks | Switch spoofing and double-tagging VLAN hopping (sandbox host reaching VLAN 40 at Layer 2) | `switchport nonegotiate`, `switchport trunk native vlan 999`, `switchport trunk allowed vlan ...` |
| Unused ports shut down in VLAN 998 | A device attached to a free port landing in a zone | `switchport access vlan 998`, `shutdown` |
| DHCP snooping, uplinks trusted (addresses are static, so any DHCP offer from an access port is rogue) | Rogue DHCP server handing out the attacker as gateway | `ip dhcp snooping ...` |
| Storm control on access ports | Broadcast flood inside a VLAN | `storm-control broadcast level 5` |
| One VLAN per zone; OT on its own router interface | Lateral movement at Layer 2 between zones | VLAN plan of section 1 |
| WPA2-PSK with AES on the resident WLAN; residents behind NAT on the WAN side only | Eavesdropping and frame injection on the wireless link; the WLAN is outside every internal zone by construction | section 5.9 |

**PT note.** Dynamic ARP inspection is not offered on the 2960 in Packet Tracer; it is listed in
5.8 as a real-hardware control. If `storm-control` is rejected on a model, omit it.

Limit to state: F6 (officer station to the emergency server) and anything else inside one VLAN
is not filtered by the router. On real switches a port ACL or private VLANs would restrict it; in
the prototype the emergency service itself checks the peer address, the client certificate
`officer-01` and the officer login.

## 7. Risk profiles and countermeasures, Layers 2 to 7

Brief Task 1.D: "Explore potential network package risk profiles and mention potential risks and
countermeasures". Each row names the packet-level risk, where it would appear in this topology,
and the control in the Packet Tracer model and in the prototype.

| Layer | Packet-level risk | Where in this topology | Countermeasure in the Packet Tracer model | Countermeasure in the prototype (file) | Residual risk |
|---|---|---|---|---|---|
| 2 Data link | MAC flooding, ARP spoofing (man in the middle between a server and its gateway) | Any access port; worst on VLAN 40 (city) and VLAN 20 (emergency) | Port security, one sticky MAC per port; DHCP snooping; DAI on real hardware | One veth pair per zone: a zone namespace has a single neighbour, the router. All payloads TLS 1.3 with certificate checks, so a man in the middle sees and changes nothing useful | Inside VLAN 20 officers and the emergency server share a segment |
| 2 | VLAN hopping (DTP negotiation, double tagging through the native VLAN) | Trunks DSW1 to ASW-IT / ASW-OT; goal: sandbox frame into VLAN 40 | `switchport nonegotiate`, native VLAN 999 unused, explicit allowed-VLAN lists | No shared Layer 2 between zones at all (separate veth pairs) | Misconfiguration of a trunk |
| 2 | Spanning-tree manipulation (rogue root bridge) | Access ports | BPDU guard, PortFast, root fixed on DSW1 | No spanning tree: the bridge `sc-wan` has `stp_state 0` and no redundant path | None in the lab |
| 2 | Wireless eavesdropping, rogue association, deauthentication | Resident WLAN on WR-RES | WPA2-PSK AES; WLAN sits on the WAN side behind NAT; no internal VLAN is reachable from it | Residents are WAN clients; the API is HTTPS only | Shared passphrase; WPA2 deauthentication frames are not protected (WPA3 / 802.11w is) |
| 3 Network | IP spoofing (forged source to pass an ACL or to hide a flood) | G0/0 from the WAN; any zone interface | Inbound ACLs name the source subnet per interface; uRPF on real hardware | `pre_raw` chain: source must match the arrival interface; `rp_filter=1` (`nftables-hardened.nft` section B, `netns-up.sh` step 5) | Spoofing inside the WAN /24 cannot be told apart at Layer 3 |
| 3 | Lateral movement by routing: sandbox to OT, WAN to any internal zone | SC-RTR | Default `deny ip any any` per interface; explicit `deny ... 10.50.30.0 -> 10.50.40.0 log`; DSW1 has `no ip routing` | `forward` chain policy drop, flow rules F1 to F8, `log_drop_sandbox_ot`, `log_drop_wan` (section C); checked by `verify-isolation.sh` | A compromised banking host may still use F2, F3 and F7 |
| 3 | Fragmentation attacks (tiny or overlapping fragments to evade filters, reassembly exhaustion) | G0/0 | ACLs match initial fragments only; `no ip unreachables`; on real hardware `deny ip any any fragments` | `pre_defrag` chain drops every fragment before reassembly (section A) | None for this system: no flow needs fragments |
| 3 | ICMP abuse (redirects, floods, reconnaissance by unreachable messages) | All interfaces | `no ip redirects`, `no ip unreachables`; only echo to the gateway is permitted | Router drops instead of rejecting (no ICMP errors to an attacker); echo to the gateway rate limited (section E); redirects off (`netns-up.sh`) | Ping of the gateway shows it exists |
| 4 Transport | TCP SYN flood on the public port (half-open connections exhaust the listener's queue) | WAN to SRV-BANKING 8443 | ACL limits the target to one port; `ip tcp intercept` / policing on real hardware; ZBF inspection (5.8) | `wan_8443` chain: per-source SYN meter, per-source connection limit, global SYN limit (section D); SYN cookies in the banking namespace | A flood from many addresses inside the permitted prefix shares the global budget with residents |
| 4 | UDP flood | WAN to any address | No UDP from the WAN is permitted by WAN-IN | Dropped by `log_drop_wan`; the collector on 9700 also authenticates and rate limits each datagram | CPU cost of dropping on the router |
| 4 | Port scanning, ACK and FIN/NULL/XMAS scans to map the filter | WAN | Only 8443 answers; stateless `established` lines let an ACK probe through to hosts that are flow peers | Invalid conntrack states and impossible flag sets dropped (`pre_raw`, `nf_conntrack_tcp_loose=0`) | The open port 8443 is visible by design |
| 4 | Starvation of the emergency channel by bulk traffic on a shared link | G0/2 towards the city | LLQ: `priority` class for 9444 and 9543 (`PM-OT-OUT`) | HTB rate with a strict `prio` band for 9444 and 9543 (`tc-qos.sh`); separate listener, pool and queue in the city | Priority traffic itself is trusted not to flood (it is authenticated and comes from two hosts) |
| 4 | Session hijacking, RST injection | Any routed TCP flow | Zone separation keeps an off-path attacker from seeing sequence numbers | TLS 1.3 on every TCP link: injected data fails the record check; kept-alive connections are re-opened by the clients | An on-path attacker can still reset connections (availability only) |
| 5 to 6 Session, presentation | TLS downgrade, weak cipher negotiation, certificate forgery, unauthenticated internal peers | WAN to banking; every inter-zone link | Not modelled by Packet Tracer (HTTPS service only) | TLS 1.3 only; project CA; client certificates required on links into city and emergency; peer CN and address allowlists (`TlsContexts`, `LineServer`) | Keys are files on disk; no revocation |
| 5 to 6 | Replay of captured packets or sessions | WAN, DMZ to OT link | Not modelled | TLS record protection; signed command envelope with nonce, sequence window and 5 s time window (`ReplayGuard`) | Records after the last checkpoint (see spec section 7) |
| 7 Application | HTTP flood, credential stuffing, expensive-request floods (login) | WAN to banking API | Packet Tracer shows only the permitted HTTPS flow | Token bucket per source and global, bounded queue with `429`/`503`, body and header limits, lock-out after 5 failures (`RateLimiter`, `BankingMain`) | Lock-out can be turned against a known user name |
| 7 | SQL injection, command injection, malformed or oversized JSON | banking API | Not modelled | Prepared statements only, strict identifier patterns, size and depth limited JSON codec, no shell | Logic errors outside these classes |
| 7 | Privilege escalation, confused deputy (bank asked to issue a command it must not issue), forged commands | banking to city, emergency to city | The ACLs restrict which host may talk to which port; nothing more can be shown in Packet Tracer | Capability tokens with scopes checked by `SecurityGateway`, Ed25519 signatures per issuer, separate keys for payments and delinquency | Compromise of an issuer key within its scope |
| 7 | Cross-site request forgery | Resident browser | Not modelled | Bearer token in the `Authorization` header only, `Origin` check | Malicious browser extension |
| 7 | Compromised third-party crypto adapter used as a stepping stone | SRV-CRYPTO | Sandbox VLAN 30 with replies-only ACL and explicit deny towards VLAN 40 | Own namespace, own OS user, no signing key, no token, replies re-validated by banking, 100 ms timeout and circuit breaker (`sandbox-run.sh`, `CryptoClient`) | Wrong quotes within the validated ranges |

## 8. Order of work in Packet Tracer

1. Place the devices of section 2 and cable them as in section 3. Label the zones with coloured
   rectangles (WAN, DMZ, Safety, Sandbox, OT, Mgmt).
2. Configure the hosts (section 4) and WR-RES (5.9).
3. Paste 5.1 to 5.4 into the switches, 5.5 into SC-RTR. Check `show vlan brief`,
   `show interfaces trunk` on the switches and `show ip interface brief` on SC-RTR. In Realtime
   mode, ping from each server to its gateway: all succeed.
4. Before the access lists: ping from SRV-CRYPTO to SRV-CITY. It succeeds. Screenshot it; this is
   the unsegmented behaviour.
5. Paste 5.6 and 5.7. Repeat the ping of step 4: it fails. Then run section 9.
6. Save as `network/smartcity.pkt` (the file is small and goes into the zip).

## 9. Verification in Simulation mode and screenshots

Switch to Simulation mode, Edit Filters: show only ICMP, TCP, UDP, ARP. For a flow on a given
port use **Add Complex PDU** (the open envelope icon): click the source device, then the
destination device; in the dialog choose a TCP application for TCP flows (for example HTTP) or a
UDP application for the metrics flow (for example TFTP), overwrite **Destination Port** with the
port of the row, leave the source port, set **One Shot**, Time 0, and press Create PDU. Then
press Play and watch where the envelope stops. Click the envelope at the router to open the PDU
information: for a denied packet the In Layers pane states that the inbound access list denied
it; that pane is the screenshot.

| # | Source | Destination | Protocol / port | Expected | Where it stops | Access-list line that decides |
|---|---|---|---|---|---|---|
| V1 | PC-KALI | SRV-BANKING | TCP 8443 | permitted | delivered to SRV-BANKING (which answers RST: no such service on a Server-PT; the point is that the router forwarded it) | WAN-IN permit 8443 |
| V2 | PC-KALI | SRV-BANKING | TCP 443 (or browser `https://10.50.10.2`) | permitted (PT-ONLY line) | page loads | WAN-IN permit 443 |
| V3 | PC-KALI | SRV-CITY | TCP 9444 | denied | SC-RTR G0/0 inbound | WAN-IN deny any |
| V4 | PC-KALI | SRV-CITY | ICMP (simple PDU) | denied | SC-RTR G0/0 inbound | WAN-IN deny any |
| V5 | PC-KALI | SRV-EMERGENCY | TCP 9543 | denied | SC-RTR G0/0 inbound | WAN-IN deny any |
| V6 | SRV-CRYPTO | SRV-CITY | TCP 9443 | denied | SC-RTR G0/1.30 inbound | SANDBOX-IN explicit deny to 10.50.40.0 |
| V7 | SRV-CRYPTO | SRV-CITY | TCP 9444 | denied | SC-RTR G0/1.30 inbound | same |
| V8 | SRV-CRYPTO | SRV-EMERGENCY | TCP 9543 | denied | SC-RTR G0/1.30 inbound | SANDBOX-IN deny any |
| V9 | SRV-CRYPTO | SRV-MONITOR | TCP 9701 | denied | SC-RTR G0/1.30 inbound | SANDBOX-IN deny any |
| V10 | SRV-CRYPTO | SRV-MONITOR | UDP 9700 | permitted | delivered | SANDBOX-IN permit udp 9700 |
| V11 | SRV-BANKING | SRV-CITY | TCP 9443 | permitted | delivered | DMZ-IN F3 |
| V12 | SRV-BANKING | SRV-CITY | TCP 9444 | denied | SC-RTR G0/1.10 inbound | DMZ-IN deny any |
| V13 | SRV-BANKING | SRV-CRYPTO | TCP 9100 | permitted | delivered | DMZ-IN F2 |
| V14 | SRV-EMERGENCY | SRV-CITY | TCP 9444 | permitted | delivered | SAFETY-IN F4 |
| V15 | PC-OFFICER | SRV-CITY | TCP 9444 | denied | SC-RTR G0/1.20 inbound | SAFETY-IN deny any (only the service's address may) |
| V16 | PC-OFFICER | SRV-EMERGENCY | TCP 9543 | permitted | delivered by ASW-OT, never reaches SC-RTR | none (same VLAN) |
| V17 | SRV-MONITOR | SRV-CITY | TCP 9444 | permitted | delivered | MGMT-IN F5 |
| V18 | SRV-CITY | SRV-MONITOR | TCP 9701 | permitted | delivered | OT-IN F8 |
| V19 | SRV-CITY | SRV-BANKING | TCP 8443 | denied | SC-RTR G0/2 inbound | OT-IN deny any |
| V20 | LAPTOP-RES | SRV-BANKING | TCP 8443 | permitted | delivered; source seen by SC-RTR is 10.50.0.60 | WAN-IN permit 8443 |
| V21 | LAPTOP-RES | SRV-CITY | ICMP | denied | SC-RTR G0/0 inbound | WAN-IN deny any |

After the PDUs, on SC-RTR:

```
show access-lists
show policy-map interface g0/2
show ip interface g0/1.30
```

Screenshots for the report:

| Id | Content |
|---|---|
| PT-1 | Logical topology with the zone rectangles and labels |
| PT-2 | `show vlan brief` and `show interfaces trunk` on DSW1 |
| PT-3 | `show ip interface brief` on SC-RTR |
| PT-4 | Step 4 of section 8: sandbox reaches the city before the access lists exist |
| PT-5 | Simulation panel after V6: envelope stopped at SC-RTR with the red cross |
| PT-6 | PDU information of V6 at SC-RTR, In Layers, with the access-list text |
| PT-7 | Event list of V11 (permitted, delivered) |
| PT-8 | PDU information of V3 at SC-RTR (WAN to OT denied) |
| PT-9 | `show access-lists` with the match counters after V1 to V21 |
| PT-10 | `show policy-map interface g0/2` after V11, V14 and V17: matches in CM-PRIORITY and CM-ACTUATION |
| PT-11 | `show port-security interface fa0/3` on ASW-OT and `show spanning-tree summary` |
| PT-12 | WR-RES wireless security page (passphrase hidden) and LAPTOP-RES associated |

Results to record (no value is filled in here):

| Check | Expected | Observed | Screenshot |
|---|---|---|---|
| V1 to V21 | as in the table above | | |
| Matches on SANDBOX-IN explicit deny after V6, V7 | 2 or more | | PT-9 |
| Matches on WAN-IN final deny after V3, V4, V5, V21 | 4 or more | | PT-9 |
| Packets in CM-PRIORITY after V14, V17 | more than 0 | | PT-10 |
| Packets in CM-ACTUATION after V11 | more than 0 | | PT-10 |
| Commands Packet Tracer rejected | list them | | |
