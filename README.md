# Network Traffic Analysis: NetSupport RAT Infection

## Summary
On 28 February 2026 at 19:55:51 UTC, a Windows host (DESKTOP-TEYQ2NR,
user Becka Rolf) began communicating with 45[.]131[.]214[.]85 using
NetSupport Manager. It then checked in about every 60 seconds,
consistent with RAT command-and-control.

## Scenario
A SIEM alert reported NetSupport Manager RAT activity from
45[.]131[.]214[.]85 on TCP 443. My task was to identify the affected host
and user from a packet capture.

**Tool:** Wireshark

## Investigation

### 1. Find the internal host
IPv4 conversations showed 10.2.28.88 as the main internal host.

![IPv4 conversations](screenshots/01-conversations.png)

### 2. Confirm the alert
Filter: `ip.addr == 45.131.214.85`

The host opened a TCP connection to the flagged server, then sent plain
HTTP over port 443. The source MAC is the victim's.

![Traffic to the flagged server](screenshots/02-c2-traffic.png)

### 3. Identify the host name
Filter: `dhcp || nbns`

![NBNS registration](screenshots/03-hostname.png)

### 4. Identify the user
Filter: `kerberos.CNameString && ip.src == 10.2.28.88`

![Kerberos username](screenshots/04-username.png)

Filter: `samr.samr_UserInfo21.full_name`

![SAMR full name](screenshots/05-full-name.png)

### 5. Examine the traffic
Following the TCP stream showed the NetSupport User-Agent and server
header, `CMD=POLL` check-ins and `CMD=ENCD` messages with encoded data.

![TCP stream](screenshots/06-tcp-stream.png)

### 6. Check for beaconing
Filter: `ip.addr == 45.131.214.85 && http.request`

After four initial POSTs, the gaps between requests were about 60 seconds.

![Time between POST requests](screenshots/07-beaconing.png)

## Victim details
| Item | Value | Source |
|---|---|---|
| IP address | 10.2.28.88 | IPv4 conversations |
| MAC address | 00:19:d1:b2:4d:ad | Ethernet header |
| Host name | DESKTOP-TEYQ2NR | NBNS |
| Username | brolf | Kerberos AS-REQ |
| Full name | Becka Rolf | SAMR QueryUserInfo |

## Indicators of compromise
| Type | Value |
|---|---|
| IP | 45[.]131[.]214[.]85 (TCP 443) |
| URL | hxxp://45[.]131[.]214[.]85/fakeurl.htm |
| User-Agent | NetSupport Manager/1.3 (also used legitimately) |

## Recommended actions
1. Isolate DESKTOP-TEYQ2NR from the network.
2. Block 45[.]131[.]214[.]85 at the firewall.
3. Reset the password and sessions for brolf.
4. Find and remove NetSupport and its persistence, or reimage.
5. Check other hosts for the same indicators.
6. Alert on plain HTTP over port 443.

## Limitations
The encoded data was not decoded, so the attacker's actions are unknown.
I did not determine how the host was infected.

## Sources
Training capture "Easy as 123" (2026-02-28) from
malware-traffic-analysis.net. This is an exercise, not a real incident.
