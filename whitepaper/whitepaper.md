# Free Speech: Decentralized Network Formation and Probabilistic Micropayments on Solana

**Brian J. Fox**

December 24, 2026 · Version 0.3.1 (draft)

> "Free Speech" is a working name for the protocol, the network, and its token. It appears throughout this document and can be replaced without affecting the design.

## Abstract

As methods for censoring Internet access and for discovering private browsing information have become more effective, interest in anonymization methods has grown. Existing approaches to unrestricted, unsurveilled Internet access, such as Tor and I2P, depend on a small population of unpaid volunteers to host relays and exit nodes. That leaves a sophisticated attacker with a tractable number of nodes to monitor or compromise. This paper presents a market-based, fully decentralized, anonymous peer-to-peer system built on "bandwidth mining," which addresses the shortage of relays and exit nodes by paying the people who run them.

The system uses the Solana blockchain for settlement. Payment is made with probabilistic micropayment tickets that are exchanged off-chain and redeemed through a Solana program, so that the cost of paying for a packet stays far below the cost of the packet itself.

This paper describes a system that has not yet been built. Parameters, library choices, and specific cryptographic algorithms will change as implementation proceeds. The purpose and the structure of the system will not.

Contributions include:

- A stochastic payment mechanism on Solana with transaction costs on the order of a packet
- A commodity specification for the sale of bandwidth
- A method for distributed inductive proofs in peer-to-peer systems that makes Eclipse attacks arbitrarily difficult
- A security-hardened auction mechanism suited to the sale of bandwidth when an attacker may alter their bid as part of an attack
- A fully distributed, anonymous bandwidth market

### Provenance

The core idea for this freedom-of-speech VPN-like application came from a whiteboard drawing by Brian J. Fox in February of 2017.  He started a company called Orchid, and this design descends from the Orchid protocol whitepaper, version 0.9.2 (May 2018) [1], of which Brian was a principal co-author. The market structure, the Medallion concept, the auction analysis, and the collusion analysis originate there. This document restates that design in new text, replaces Ethereum with Solana as the settlement layer, and revises every part of the design that the change of blockchain touches. Where I found errors in the earlier paper's arithmetic or citations, they are corrected here.

## Contents

1. [Introduction](#1-introduction)
2. [Why Solana](#2-why-solana)
3. [Alternative Approaches](#3-alternative-approaches)
4. [Attacks](#4-attacks)
5. [The Market](#5-the-market)
6. [Medallions](#6-medallions)
7. [Payments](#7-payments)
8. [Bandwidth Mining](#8-bandwidth-mining)
9. [Performance Scaling](#9-performance-scaling)
10. [Building Blocks](#10-building-blocks)
11. [Future Work](#11-future-work)
12. [References](#references)

Appendices

- A. [Auctions](#appendix-a-auctions)
- B. [Attacks and Security](#appendix-b-attacks-and-security)
- C. [Medallion Engineering Specification](#appendix-c-medallion-engineering-specification)
- D. [Payment Protocol and Definitions](#appendix-d-payment-protocol-and-definitions)
- E. [Additional Payment Details](#appendix-e-additional-payment-details)
- F. [Related Work](#appendix-f-related-work)
- G. [Wire Protocol](#appendix-g-wire-protocol)

---

## 1. Introduction

The Free Speech Protocol organizes bandwidth sellers into a structured peer-to-peer (P2P) network called **the Market**. Customers connect to the Market and pay bandwidth sellers to form a **proxy chain** to a specific resource on the Internet.

Unlike the usual ways of sending and receiving data over the Internet, a proxy chain separates information about the source of data from information about its destination. No single relay or proxy holds both pieces of information, or knows the identity of someone who does. The structure of the Market reinforces this separation by resisting **collusion attacks**, in which a group of bandwidth sellers combine what they know to overcome it.

The participants in a proxy chain are:

- **Source node** or **customer**: the participant who initiates a connection.
- **Relay node**: an intermediary that forwards network traffic.
- **Proxy** or **exit node**: the participant that connects to the requested Internet site.
- **Bandwidth seller**: a relay or a proxy.

Other systems also compartmentalize knowledge of source and destination. This one adds two things: **fixed-rate relaying** to defeat traffic analysis, and an incentive to participate that has nothing to do with hiding or discovering information, namely payment in tokens.

Before describing the system in detail, this section reviews the three core problems it solves and the general solution chosen for each.

### 1.1 The Traffic Analysis Problem

**Problem statement.** You are in a cafeteria full of mathematicians and want to send a message to a friend across the room without anyone else learning that you did. You have not agreed on a protocol in advance, so every implementation detail must be stated out loud to the whole room. What can be done?

An elegant solution, proposed by Chaum in 1981 [2], is to have every person act as both a relay and a recipient. Participants prepare encrypted messages that are the digital equivalent of envelopes inside envelopes. To send a message to Alice, you compute

$$\mathrm{Enc}(\text{“To Bob”} \parallel \mathrm{Enc}(\text{“To Alice”} \parallel \mathrm{Enc}(\mathit{message}, \mathrm{Alice}), \mathrm{Bob}), \mathrm{Carol})$$

and hand it to Carol, who decrypts it and passes the result to Bob, who decrypts it and passes the result to Alice. To defeat traffic analysis, everyone sends a fixed number of messages every cycle. To handle replies, Bob and Carol remember a unique message identifier and pass replies back along the chain.

The central weakness of this method is **collusion**. If Bob and Carol cooperate, they can determine who sent a given message and to whom.

### 1.2 The Sybil Problem

The cafeteria uses physical bodies to prevent **Sybil attacks**, in which one participant pretends to be an arbitrarily large number of users [3]. Digital systems have no such protection.

**Problem statement.** How can we know that someone is "real" in a purely digital setting?

Hashcash [4] offers a solution. If anyone who claims to be real must spend computational resources to back the claim, then an attacker who claims to be an enormous number of participants must actually possess an enormous amount of computation.

### 1.3 The Random Selection Problem

The cafeteria also assumes an easy way to reach every other participant: yelling. A Chaumian mix that is maximally resistant to collusion needs to select relays at random from those that are real. Done naively, this requires every user to be told whenever anyone joins or leaves, which costs $O(n^2)$ notifications in a network of $n$ peers.

**Problem statement.** How can we maintain a distributed list of all currently real relays that minimizes network overhead and supports efficient random selection of peers?

The Chord distributed hash table (DHT) [5] solves this. Peers are assigned unique addresses in a large space and connected so that a lookup takes $O(\log n)$ steps. Adding or removing a peer requires notifying only $O(\log n)$ others.

### 1.4 System Overview

The Free Speech Protocol is a combination of these three solutions. Peers must produce **Medallions** to demonstrate that they are real. They are then organized into a distributed P2P network, the Market. To keep Market participants honest, every peer checks the behavior of its neighbors. Customers use the Market to select random peers for Chaumian message forwarding. To give peers a reason to participate, customers pay relays and proxies for each byte forwarded.

The idea is simple. The difficulty is in the details: the system must be fully decentralized, fully autonomous, and anonymous, and it must handle payments. Much of this document is therefore about preventing attacks on customer security, on performance, and on the system's economic soundness. Attack analysis takes up much of the paper, but it is a consequence of the environment the Market operates in and not the point of the design. Every design detail serves a real-world solution to the three problems above.

## 2. Why Solana

The original design settled payments on Ethereum and tied Medallions to Ethereum block digests. This design uses Solana [6] for both. The change affects the following parts of the system, each of which is treated in detail later.

**Settlement cost.** The payment scheme exists because an on-chain transaction costs far more than a packet. That remains true on Solana, where a transaction fee still buys megabytes of bandwidth, so probabilistic micropayments are still required. What changes is the scale. Redeeming a winning ticket on Solana costs a small fraction of what it cost on Ethereum, which allows winning tickets to be worth less and to occur more often. Sellers see less variance in income, and customers need to lock up smaller deposits. See [Section 7.6](#76-transaction-costs-on-solana).

**Accounts and programs.** Ethereum contracts hold their own state. Solana programs are stateless code that operates on separate accounts. The customer's ticket funds and penalty escrow become token accounts owned by program-derived addresses, and replay protection for redeemed tickets becomes a small receipt account whose storage deposit is refunded when the ticket expires. See [Appendix D](#appendix-d-payment-protocol-and-definitions).

**Signatures and hashes.** Ethereum favors ECDSA over secp256k1 and Keccak-256 because the EVM makes them cheap. Solana's native signature scheme is Ed25519 [7], and SHA-256 is available to programs as an inexpensive system call. The protocol adopts Ed25519 and SHA-256 throughout. Because NaCl, the cryptographic library used for the network layer, is built on the same curve, the whole system uses one family of primitives.

**The token.** The payment token is an SPL token. SPL token amounts are unsigned 64-bit integers, which constrains the choice of supply and divisibility. See [Section 7.7](#77-the-token).

**The time source for Medallions.** Solana produces a block roughly every 400 milliseconds, far too often to require new proof-of-work for each one. Medallions are instead tied to the block hash at the start of a fixed-length **Medallion cycle** measured in slots. See [Section 6](#6-medallions).

**Censorship and availability.** Solana is a proof-of-stake network with a published leader schedule, a history of occasional outages, and client access that is concentrated in a small number of RPC providers. Each of these changes the analysis of whether payments can be blocked. See [Section 7.8](#78-censorship-resistance).

**Upgradeability.** Solana programs can be replaced by whoever holds their upgrade authority. A payment program that holds customer deposits must not be changeable by any party, so the upgrade authority is revoked at deployment. See [Section 7.5](#75-payment-scheme).

**What does not change.** The Market, the routing structure, the auction strategy, the relay specification, and the collusion analysis are independent of the blockchain. Sybil resistance still rests on proof-of-work Medallions and not on Solana's stake. A party that acquired a large share of SOL could interfere with payment settlement, but could not buy positions in the Market and could not deanonymize a chain. See [Section 6.2](#62-selection-of-proof-type).

## 3. Alternative Approaches

### 3.1 Unprotected Internet Access

Users who access the Internet without protection give their complete browsing history to their Internet service provider (ISP), which can share or sell it.

### 3.2 Virtual Private Networks

A virtual private network (VPN) encrypts a subscriber's traffic, carries it across an insecure network, then decrypts it and retransmits it onto another. The retransmission helps users get around access restrictions imposed by websites and, to a lesser extent, reduces tracking of their browsing. The encryption prevents the user's ISP from seeing the traffic.

This works by making the VPN provider the user's new ISP. Any attack the ISP could perform, the VPN provider can perform as easily. VPN providers face more competition than ISPs, but they hire from the same pool of people and run the same bandwidth-for-cash business. The incentives that led the user to distrust the ISP apply to the VPN provider too. In addition, VPN providers reuse a known set of IP addresses, which makes them easy for commercial websites to block.

### 3.3 Tor

Tor [8] is a free software project that introduced **onion routing** to a wide audience. Users download a global list of relays and exit nodes, select from the list at random, and form onion routes from the selection. An onion route is an ordered list of relays. Packets sent along it are encrypted for each relay in turn, so every relay on the route must handle a packet before the exit node can read it. Unless several relays are compromised or run by the same operator, no relay knows both who sent a packet and where it went.

Tor's limitation is supply. Its relays are run by volunteers, there are only a few thousand of them, and the list is public. Figure 1 compares the three arrangements.

```mermaid
flowchart LR
  subgraph Direct
    direction LR
    C1((Customer)) --> I1[ISP] --> W1[Website]
  end
  subgraph VPN
    direction LR
    C2((Customer)) --> I2[ISP] --> V2[VPN provider] --> W2[Website]
  end
  subgraph Chain[Proxy chain]
    direction LR
    C3((Customer)) --> I3[ISP] --> R1[/Relay 1/] --> R2[/Relay 2/] --> P3[Proxy] --> W3[Website]
  end
```

*Figure 1. A direct connection, a VPN connection, and a proxy chain.*

## 4. Attacks

Much of the protocol is designed around preventing attacks, so this section reviews the attacks that are common against P2P networks.

### 4.1 Inference Attacks

The largest class of attacks the protocol must defend against is the class that reveals information about its users. Because the network is an overlay on the existing Internet, some information is unavoidably shared with some peers. Because payments settle on Solana, some transactional information is unavoidably visible on a public ledger. Such information is marked with an asterisk in the lists below. Any method of learning information that is not marked as unavoidably shared is an **informational attack**. [Section 8](#8-bandwidth-mining) and [Appendix B.1](#b1-collusion-attacks-on-chains) describe exactly what is shared.

Data assumed to be of interest to an attacker, independent of time:

- Real-world identity: a user's name, government identifiers, address, and so on.
- Website account information: the user's accounts at a specific website. This may differ from real-world identity.
- \*IP information: the IP address from which a user reaches the network. In some settings this is equivalent to learning real-world identity.
- \*Solana information: the keys associated with a user's wallet (\*public or private). In some settings this is equivalent to learning real-world identity.
- \*Network information: the keys associated with a node's current business on the network (\*public or private).

Behavioral information assumed to be of interest to an attacker, tied to a time and a chain:

- \*Customer identification: the attacker learns the IP address of a customer.
- \*Relay identification: the attacker learns the IP address of a relay.
- \*Proxy identification: the attacker learns the IP address of a proxy.
- \*Link identification: the attacker learns that two IP addresses were used in the same chain.
- \*Website access: the attacker learns that an outbound connection was made from the network to a specific website.
- \*Webserver access: the attacker learns that an outbound connection was made from the network to a specific webserver, which may host many websites.
- \*Solana linking: the attacker learns that a Solana public key is held by a user of the network.
- \*Purchase linking: the attacker learns that two transactions share a payer.
- \*Purchase information: the attacker learns the quantity and timing of bandwidth sent over a chain.

All of this behavioral information is shared with some other node during normal operation. In most settings a user is harmed only if an attacker learns several pieces at once. To say that user X accessed website Y, the attacker needs customer identification, website access information, and several link identifications. For this reason, peers that follow the specification do not store or share any of the above except as needed to provide the service a customer has bought.

Deanonymization that relies on statistical modeling of system behavior is called an inference attack or monitoring attack. These are often combined with probing moves such as carefully crafted or timed requests, or with other attacks such as knocking a specific peer off the network and watching how traffic patterns respond. Examples from the literature:

- Inferring medical conditions, family income, and investment choices from encrypted web traffic [9].
- Deanonymizing mix-network traffic from global traffic logs [10].
- Learning the private key of an OpenSSL server through timing analysis [11].

### 4.2 Economic Attacks

Unlike similar systems, this protocol must also defend its payment mechanism. This paper uses the following taxonomy:

1. **Economic exploits.** Profitable undesirable behavior. For example, if sellers offer "free sample" bandwidth, some users will consume nothing but free samples.
2. **Economic denial of service (EDoS).** Using payments to overwhelm another node with purchases and take it offline.

### 4.3 Sybil Attacks

Malicious actions performed by pretending to be many users are called Sybil attacks [3]. Examples include submitting many reviews to an online marketplace and getting faster BitTorrent downloads by posing as many peers [12].

### 4.4 Eclipse Attacks

In an Eclipse attack, the attacker's goal is to hide part of a system from the rest. The method is usually the network equivalent of privilege escalation: gain control of network positions that carry more influence, then use that influence to gain more. Examples:

- Monopolizing the connections of a Bitcoin node, which enables double spending and attacks on consensus with far less than half the network's computing power [13].
- Removing a file from the BitTorrent DHT by taking over the address space associated with it [14].

### 4.5 Man-in-the-Middle Attacks

Actions that can be performed only after inserting oneself between two communicating parties are man-in-the-middle attacks. Encrypted traffic can be logged for metadata analysis ([Section 4.1](#41-inference-attacks)). Unencrypted traffic can also be altered. If key exchange is not secured, the attacker can trick each party into accepting the attacker's key as the other party's.

### 4.6 Quality of Service Attacks

Some adversaries will be satisfied with making the network slow for everyone and thereby discouraging its use.

### 4.7 Denial of Service Attacks

Attacks that take a specific resource offline are denial of service (DoS) attacks. System behavior in unexpected circumstances is often poorly specified and poorly tested, which makes DoS useful for deanonymizing nodes in P2P networks. Notable examples:

- Targeted DoS used with Sybil-based monitoring to deanonymize Tor traffic [15].
- DoS used to gain control of I2P's floodfill database with a small number of Sybil nodes, deanonymizing traffic on that network [16].

### 4.8 Hacking

A motivated attacker may directly compromise nodes, turning historically trustworthy peers into attack vectors. When bandwidth is sold in chains, compromising one node after another may eventually allow an attacker to trace a connection backward. Such attacks matter, but they are outside the scope of the protocol. If the design achieves its goals, this will be the main remaining attack on its users.

## 5. The Market

The Market is the foundation of the protocol. It is a distributed P2P network that supports the purchase and sale of bandwidth among relays, proxies, and customers. Entry to the Market and continued participation in it require a proof-of-work called a Medallion. The Market's structure resembles a distributed hash table and can be thought of as an extension of the corrected Chord protocol [5, 17].

### 5.1 Fundamental Market Operations

The Market provides:

- A way for **Peddlers** to join.
- A way to ask a Peddler what services it sells.
- A way to select a Peddler at random, weighted by computational resources, such that the **lookup property** holds:

$$\mathit{lookup}(\mathit{random\ address}) \implies \mathit{random}(\mathrm{Peddler})$$

A Peddler is the Market's equivalent of a Chord node. It tracks its close neighbors in a **signed routing table**, the analog of Chord's finger table. Every relay and every proxy must be a Peddler. Customers need not be.

The lookup property matters because it lets a customer bound risk. If a Peddler is chosen at random from $n$ Peddlers of which $a$ belong to an attacker, then

$$P(\text{chosen Peddler is honest}) = 1 - \frac{a}{n}$$

To implement these operations, the Market takes the form of a DHT with no keys and no values. To select at random, a customer generates a uniformly random 256-bit address and locates the Peddler closest to it on a ring of size $2^{256}$.

### 5.2 Fundamental Peddler Operations

A Peddler supports four operations:

- **List Services.** Returns the services the Peddler sells.
- **Get Routing Table and Medallion.** Returns the Peddler's Medallion, its signed routing table, and its price for relaying traffic to members of that table.
- **Relay Traffic.** Pays the Peddler to forward traffic to one of the peers in its routing table.
- **Purchase Service.** Employs the Peddler as a service provider.

A Medallion is the Market's license to participate. A Peddler without a current Medallion is dropped from the Market within about one Medallion cycle. The first two operations let a customer navigate to a Peddler of interest. The last two let the customer buy from that Peddler once it is found. [Appendix G](#appendix-g-wire-protocol) gives the encoding of each.

Navigation through the Market works the same way traffic moves through a chain. A customer connects to a known Peddler (found through bootstrapping, [Section 5.6](#56-finding-entry-nodes)), inspects its routing table, and pays to forward traffic to the listed Peddler closest to the target address, repeating until the target is reached. The customer's IP address stays hidden from all but the first Peddler, and random access to any Peddler costs $O(\log^2 n)$ packets.

Every Market operation that consumes bandwidth is paid for like any other use of bandwidth. The net cost to a Peddler is small, because a Peddler sells bandwidth for Market operations at least as often as it buys it. Charging for these operations prevents the abuse described in [Appendix E](#appendix-e-additional-payment-details).

### 5.3 Routing Structure

Peddlers are connected using the corrected Chord scheme. Chord was chosen over Kademlia [18] because its literature is more mature and because its corrected form has a rigorous correctness argument [17].

Peddler addresses are integers on a ring of size $2^{256}$. The distance $d$ from address $a$ to address $b$ is defined by

$$a, b, d \in [0, 2^{256}), \qquad a + d \equiv b \pmod{2^{256}}$$

For a Peddler at address $e$, the **forced connections** are the Peddlers nearest to each of the target points

$$e + t, \qquad t \in \lbrace 2^0, 2^1, 2^2, \ldots, 2^{255}\rbrace$$

Many of these target points resolve to the same Peddler, so a Peddler in a Market of $n$ Peddlers has about $\log_2 n$ distinct forced connections.

This scheme provides two properties:

1. **Finite, deterministic connections.** Every Peddler has at most 256 forced connections, and which Peddlers they are is determined by the addresses in the Market, not by the Peddler's own choice.
2. **Logarithmic traversal.** Each hop at least halves the remaining distance to a target address, so a lookup takes about $\log_2 n$ hops.

### 5.4 Medallions in the Market

Medallions serve two purposes in the Market:

- They prevent cheap entry, which would allow Sybil attacks.
- They prevent an attacker from choosing a location in the Market.

To keep an attacker from running more Peddlers than its share of total computational power allows, every Peddler checks the validity of all its connections' Medallions every Medallion cycle. A connection that cannot supply a valid Medallion is dropped.

A Peddler computes a new Medallion every cycle, but its address must stay fixed for as long as it keeps the same key. The address is therefore taken from the first Medallion the Peddler produced under that key, its **founding Medallion**:

$$\text{Peddler address} = H(\text{founding Medallion})$$

A Peddler presents its founding Medallion together with its current one. Any member of the Market can verify a Peddler's location from the founding Medallion alone. Because the address is the output of a hash over a proof-of-work, a Peddler cannot choose where it sits. An attacker who wants a particular neighborhood must generate Medallions until one happens to fall there, which makes Eclipse attacks expensive. The Medallion specification is in [Appendix C](#appendix-c-medallion-engineering-specification).

### 5.5 Signed Routing and Eclipse Attacks

No one in a distributed network has a global view, except possibly an attacker. It is therefore hard for a participant to tell whether it has been eclipsed into a malicious, isolated subnetwork. If a Peddler could lie about its connections without detection, it could lead a customer into a fake Market in which every participant belongs to the attacker. To prevent this, routing tables are determined algorithmically and verified by the peers they contain.

When a Peddler wants to establish its forced connections $C_1, \ldots, C_k$, it must prove to each $C_i$ that every other $C_j$ is a member of the same Market. A witness Peddler $G$ is selected as the Peddler whose address is closest to the hash of the connection list, $H(C_1, \ldots, C_k)$. The joining Peddler then supplies:

1. Proof that every Peddler on the list can route to $G$.
2. Proof that $G$ can route to every Peddler on the list.
3. Proof that every Peddler on the list really is a forced connection of the joining Peddler.

Each proof is a chain of signed routing tables. For (1) and (2) the chains lead between each $C_i$ and $G$. For (3) the chain is the sequence of signed routing tables that led from the entry Peddler to each $C_i$. Once the proofs are accepted, each $C_i$ signs the new routing table and the joining Peddler signs theirs. For each $C_i$ that must now treat the new Peddler as one of its own forced connections, the same proof is sent on to that Peddler's connections for signature.

This is the only way to add a Peddler to the Market, so the requirements form an inductive proof of the Market's soundness. If some $C_i$ supplies a fake routing table, it will not route to the same $G$ as the others. If some $C_i$ is not in the Market, $G$ cannot route to it. If the joining Peddler has lied about which Peddlers are nearest its target points, proof (3) fails.

Two avenues remain for an attacker.

**Total capture of a neighborhood.** If an attacker generates a Medallion whose address makes every $C_i$ an attacker-controlled Peddler, the verification above is performed entirely by the attacker and proves nothing. For an attacker controlling a fraction $a/n$ of the Market, a given Medallion achieves this with probability about

$$\left(\frac{a}{n}\right)^{\log_2 n}$$

With 10% of a Market of one million Peddlers, $\log_2 n \approx 20$ and the probability is about $10^{-20}$ per Medallion. A Peddler in that position could then misdirect the lookups that pass through it, which for any single Peddler is a fraction of roughly $\log_2 n / n \approx 2 \times 10^{-5}$ of all lookups. At 100 million Peddlers the probability falls to about $10^{-27}$ and the affected fraction to about $3 \times 10^{-7}$. Any such damage is repaired at the next regeneration, described below.

**Honest membership.** An attacker who joins with a valid routing table can attack only by selling services, not by misrouting Market traffic. This is the situation assumed everywhere else in this paper: the attacker controls a share of Peddlers proportional to its share of computation. It is not an additional attack.

**Regeneration.** Long-lived P2P networks are exposed to slow Eclipse attacks, in which an attacker accumulates favorable positions over time. Signed routing can make these arbitrarily difficult by involving more peers in verification. A simpler complementary measure is to limit the lifespan of every position. Peddlers must therefore generate a new key, and so obtain a new address, at a fixed **regeneration interval**. The provisional interval is 4,000 Solana slots, a little under 30 minutes. [Section 5.9](#59-regeneration-and-handover) specifies when a position expires, how a Peddler moves to a new one without interruption, and what happens to the chains it is carrying.

### 5.6 Finding Entry Nodes

Distributing the addresses of entry nodes is difficult. A government that can obtain the list of entry nodes can block them. The approach is to embed entry-node information in services that are essential enough that blocking them would do serious collateral damage to ordinary Internet use. [Appendix B.3](#b3-firewall-circumvention) discusses bootstrapping under an adversarial firewall.

What is distributed is a **contact record**: a Peddler's address, port, and the keys needed to connect to it without any prior exchange ([Appendix G.2](#g2-links)). Only a Peddler that can accept unsolicited connections can publish one. Peddlers behind address translators take full part in the Market as relays and proxies, but are reached through Peddlers already connected to them and cannot serve as entry nodes.

### 5.7 Identifying the Real Market

None of the above helps if a fresh client cannot tell which Market is the real one. Any distribution channel for entry Peddlers must be assumed to include some that belong to an attacker and lead to a counterfeit Market. The client resolves this by estimating the total computational power behind each candidate Market and choosing the largest. Two measurements are available:

- **Density estimation.** A Peddler's forced connections are the Peddlers nearest to a set of target points, so there is a measurable gap between each ideal point and the actual connection. These gaps are samples of the spacing between Peddlers on the ring. If the observed gaps for a set of $k$ connections sum to $D$, the Market size is estimated as $n \approx k \cdot 2^{256} / D$.
- **Traversal distance.** The Market resolves a lookup in about $\log_2 n$ hops. The hop count of a lookup can be used in reverse to estimate $n$.

Density estimation alone is not enough. An attacker with a modest Sybil network is free to present its densest Peddler as the entry point of the counterfeit Market, while an entry Peddler from the real Market has a density that is a random sample. Traversal distance alone is not enough either, since an attacker can build inefficient routing tables that inflate the hop count. Fortunately, a Market with inflated hop counts scores worse on density. The client therefore traverses to a random address, saves the routing tables along the way, and computes a density estimate from the routing tables of every hop except the first two.

### 5.8 Proxy Whitelists

Some operators who are willing to act as proxies will not be comfortable offering open access. Carrying traffic to a large, well-known website has a risk profile similar to acting as a relay. Carrying arbitrary traffic may result in a visit from local law enforcement. A Peddler may therefore publish a whitelist of the sites it will connect to as a proxy, and it includes that whitelist in its response to List Services.

### 5.9 Regeneration and Handover

Regeneration ([Section 5.5](#55-signed-routing-and-eclipse-attacks)) replaces every position in the Market about every half hour. Without further rules it would also break two things that ought to outlast a position: a chain that a customer is using, and a customer's relationship with its first hop ([Section 8.2](#82-guard-nodes-and-bandwidth-burning)). This section specifies how a position ends and what survives it.

**Position lifetime.** A position is a key together with the address derived from its founding Medallion ([Section 5.4](#54-medallions-in-the-market)). It expires one regeneration interval after the first slot of its founding cycle. The founding cycle is part of the founding Medallion, so every peer can compute the expiry for itself. Peers remove an expired position from their routing tables and close their Market connections to it, exactly as they would for a Peddler with no current Medallion. Peddlers join at different times, so expirations are spread across the interval and the Market is never rebuilt all at once.

**Admission.** A position is admitted only while its founding Medallion is fresh. When a joining Peddler presents its proofs, its founding cycle must be the current cycle or one shortly before it (provisionally, the one immediately before). This bounds the time an attacker can spend searching for a founding Medallion with a favorable address, and prevents favorable ones from being held in reserve.

**Two kinds of connection.** A **Market connection** is a forced connection recorded in a signed routing table. It exists because of a position and ends with it. A **service connection** is one opened for a customer, either by the customer directly or by Initiate Connection ([Section 8.1](#81-specification-for-the-sale-of-bandwidth)), to carry the traffic of a chain. It exists because the customer is paying for it, and it lasts for as long as tickets keep arriving and the balance of trade stays within its limit. Nothing about a service connection depends on a position: its encryption key belongs to the connection, and the tickets that pay for it name the seller's Solana account ([Appendix D.3](#d3-ticket-definitions)), not its Medallion key. A service connection is therefore not closed when the position of the Peddler at either end expires. An established chain continues through the regeneration of every seller in it.

**Handover.** Nothing in the Market prevents an operator from holding two positions at once, provided it does the work for both. A Peddler uses this to regenerate without interruption. Toward the end of a position's life it generates a new key, produces a founding Medallion, and joins the Market at the resulting address by the procedure of [Section 5.5](#55-signed-routing-and-eclipse-attacks), as any newcomer would. The old position continues to serve Market operations until it expires. During the overlap the Peddler computes two Medallions per cycle. The provisional overlap, the **handover window**, is 600 slots, about four minutes. That is 15 percent of the regeneration interval, so a Peddler that regenerates this way needs about 15 percent more computation than a single position requires. The window is to be set from measured join times.

**Continuity keys.** The new position has a new key and a random new address, and nothing in the Market connects it to the old one. A customer that wants to keep a seller across a regeneration needs a way to recognize it. Each seller therefore holds a long-lived **continuity key**, an Ed25519 key pair separate from its Medallion keys and from its payment key, and includes the public half in its response to List Services. For each position it holds, the seller produces a **continuity statement** consisting of two signatures: the position's founding cycle and Medallion public key, signed by the continuity key, and the continuity public key, signed by the Medallion key. The first shows that the holder of the continuity key claims the position. The second shows that the holder of the position agrees, so that no one can claim a position belonging to someone else.

A continuity key confers nothing in the Market. It is not an input to a Peddler's address, peers do not examine it when admitting a position, and a position is subject to the same proofs whatever continuity key stands behind it. Nor does it reveal anything that was hidden. A Peddler's network address does not change when it regenerates, so any peer connected to it can already recognize it afterward. Regeneration moves a Peddler to a new place in the address space. It was never a means of concealing who operates it.

**What a customer does.** Before a seller's position expires, the seller sends over each of its service connections the founding Medallion of its new position and the continuity statement for it. The customer verifies the Medallion as it would any other and checks the statement against the continuity key it learned when it selected the seller. A customer may also ask a seller for its current Medallion at any time. The reference client asks at unpredictable times, at least once per regeneration interval, so that a seller that has stopped doing the work of a Market member is noticed.

What a customer does about a seller that cannot show a current position is the customer's decision, since the Market does not close service connections. The reference client replaces a first hop that fails this check. Its other hops are replaced on the client's own schedule in any case, and a failed check is a reason to replace one sooner.

A customer returning after an absence contacts its first hop and asks for its current Medallion, its founding Medallion, and the continuity statement. Any number of regenerations may have passed. No record of the intermediate positions is needed, because the continuity key signs each position directly. If the seller cannot be reached, or cannot show a current position, the customer selects a new first hop at random through the Market.

**What is not claimed.** A seller cannot prove how long it has been in the Market. Medallions for past cycles can be computed after the fact, because old block hashes are public. The only evidence of a seller's longevity that a customer can rely on is the customer's own history with it.

## 6. Medallions

Fully decentralized, anonymous systems are vulnerable to attacks in which one malicious user poses as thousands. To limit this, the protocol uses proof-of-work. The tokens of that scheme are called Medallions. Each Medallion cryptographically demonstrates that its creator controlled a sizable amount of computation at a specific time. Computation is expensive, so Medallions put a budget on an attacker's ability to impersonate many users.

### 6.1 Medallion Proof-of-Work

Medallions connect the protocol's core security assumption to the network as a whole. The security goal is to keep a well-funded attacker from gaining control of the network, so Medallion creation must meet three conditions:

1. A Medallion must be easy for an honest node to create.
2. A Medallion must be easy to verify.
3. Medallions must be difficult to create in bulk.

"Difficult" here means that cost scales prohibitively in time and money. One node should be able to enter the network without trouble. An attacker should find it expensive to enter many times.

Two families of mechanisms can satisfy these conditions: challenge-response protocols and cryptographic puzzles. Challenge-response protocols are a poor fit, because colluding attackers can supply one another with challenges and precompute responses. Among cryptographic puzzles [4, 19], the suitable ones are those that cannot be cheaply parallelized or built into special-purpose hardware. **Asymmetric memory-hard functions** have this property. They are expensive in memory to solve and cheap to verify, and they exploit the fact that memory and silicon area are costly to scale [20]. The protocol uses Equihash [21], which is based on the generalized birthday problem and achieves memory hardness through a time-space tradeoff. Equihash is tunable, simple, and has been used in production by several cryptocurrencies.

To produce a Medallion, a peer takes a public key $K$ and the Solana block hash $E$ for the first slot of the current Medallion cycle, and searches for an Equihash solution $S$ over a seed derived from $K$ and $E$. When a new cycle begins, a new solution must be computed to keep the Medallion current.

**Medallion cycles.** Solana produces a block roughly every 400 milliseconds, so Medallions cannot be refreshed on every block. A Medallion cycle is a fixed number of slots. The provisional value is 150 slots, about one minute, which is comparable to the refresh rate of the original Ethereum-based design. The cycle length, the Equihash parameters, and the regeneration interval of [Section 5.5](#55-signed-routing-and-eclipse-attacks) are network parameters to be set during testing.

### 6.2 Selection of Proof Type

Readers familiar with blockchains will recognize the Medallion as a relative of proof-of-work mining, and may ask why the protocol does not use proof-of-stake, proof-of-space, or proof-of-idle for admission. The question is sharper in this design than in the original, because Solana itself is a proof-of-stake system and an on-chain stake registry would be simple to build.

**Proof-of-stake.** Stake-based admission rests on the assumption that no attacker will ever control a majority of the staked token. The attack model here includes governments that are well motivated and well funded. The market capitalization of even the largest cryptocurrencies is small next to the budget of a modest country, and the capitalization of a new network token is far smaller. If Market positions could be bought with stake, a sufficiently funded party could buy enough of them to compromise the anonymity of every user, quietly and for as long as it cared to hold the stake. The protocol does not use proof-of-stake for admission because a user's privacy should not be for sale to the highest bidder.

This position is consistent with settling payments on a proof-of-stake chain. The two layers protect different things. Solana's stake secures the ledger of payments. A party controlling a large share of SOL could delay or censor ticket redemptions ([Section 7.8](#78-censorship-resistance)), which is an attack on availability. It could not acquire Market positions, could not observe chains, and could not link customers to destinations. Anonymity continues to rest on proof-of-work.

**Proof-of-space.** In a proof-of-space [22], a prover demonstrates to a verifier that it has dedicated a certain amount of storage. Computation is replaced by disk space as the scarce resource. A suitable construction has not been identified for this protocol, but the idea is attractive and is discussed in [Section 11](#11-future-work).

**Proof-of-idle.** Proof-of-idle assumes that periodic, synchronized proof-of-work is enough to demonstrate each participant's share of global computation, so that machines can sit idle between proofs. While the network is small, an organization with a supercomputing center could take control by diverting a small percentage of its capacity for the brief synchronized periods. The network will be small for a long time, so proof-of-idle is not used.

### 6.3 Medallion Specification

Generating a Medallion takes two steps: (1) generate a key pair and retrieve the block hash for the current cycle, and (2) find an Equihash solution over a seed that binds the two together. A Medallion must be tied to one public key so that it cannot be used to impersonate several peers. It must be tied to a recent block hash so that it cannot be computed in advance.

Definitions:

- $pk_m$, $sk_m$: the public and secret Ed25519 keys of peer $m$
- $c$: the Medallion cycle number
- $e_c$: the Solana block hash of the first slot of cycle $c$ (or of the first slot after it that contains a block, if that slot was skipped)
- $h(y)$: the SHA-256 digest of $y$
- $\mathrm{sig}(sk, r)$: the Ed25519 signature of $r$ under secret key $sk$
- $\mathit{seed} = h(e_c \parallel pk_m \parallel \mathrm{sig}(sk_m, e_c))$
- $\mathcal{F}_{n,k}(x)$: an Equihash solution for input $x$ at difficulty parameters $(n, k)$

A Medallion is the tuple

$$\mathcal{M} = \lbrace c,\ e_c,\ pk_m,\ \mathrm{sig}(sk_m, e_c),\ \mathcal{F}_{n,k}(\mathit{seed})\rbrace$$

for network-wide Equihash parameters $(n, k)$. Using $\mathit{seed}$ as the input to $\mathcal{F}$ binds the Medallion to the holder's secret key.

The first Medallion a peer produces under a key is its **founding Medallion**, and the cycle it was produced for is its **founding cycle**. The founding Medallion determines the Peddler's address in the Market ([Section 5.4](#54-medallions-in-the-market)) and the time at which its position expires ([Section 5.9](#59-regeneration-and-handover)). A Peddler keeps its founding Medallion for the life of the key and presents it alongside the current one. Because the address is derived from a Medallion that names a public key, anyone can demand that the Peddler at a given address prove possession of the corresponding secret key.

Verifying a Medallion requires knowing the real value of $e_c$, so every Peddler must be able to learn recent Solana block hashes. Verifying a founding Medallion requires the block hash of its founding cycle, so Peddlers retain the cycle block hashes of at least one regeneration interval. How Peddlers and customers obtain chain data without revealing themselves is discussed in [Appendix B.3](#b3-firewall-circumvention). Engineering details are in [Appendix C](#appendix-c-medallion-engineering-specification).

## 7. Payments

### 7.1 Payment Requirements

In most payment systems, the item being bought costs far more than the act of paying for it. On this network the item being bought is the forwarding of a packet. If paying for a packet cost as much as one packet, half of all traffic would be payment overhead, and if it cost more, the economics of the network would not work at all.

The network therefore needs a payment system in which bandwidth can be bought in arbitrarily small amounts at arbitrarily low transaction cost. The purpose of the network adds further requirements. A network that resists surveillance and censorship is of little use if its payment mechanism can be censored or traced, and reliance on a trusted third party would expose the network to anyone able to pressure that party.

The requirements are:

1. **Economic viability.** Making a payment is arbitrarily cheap.
2. **Unforgeability.** Only the owner of a token can spend it.
3. **Availability.** No one can prevent a payment from being sent or received.
4. **Irreversibility.** No one can reverse a past payment.
5. **Anonymity.** Participants cannot be correlated with account addresses, payment amounts, or payment times. Ideally this holds against a malicious sender or recipient as well as against observers.

The scheme described in this section meets all of these except anonymity, for which it offers pseudonymity and a path toward something stronger ([Section 7.10](#710-anonymity)).

### 7.2 Traditional Payments

In the conventional financial system, transactions are settled by negotiation among banks and payment processors, each of which keeps its own ledger. Connecting to these networks requires licenses and case-by-case business agreements. Each ledger is a single point of failure, has no cryptographic integrity, and can be modified by the entity that controls it.

Traditional payments cannot meet the requirements above. Reversal is part of the design. Identity is collected by the intermediaries, who hold records of sender, recipient, amount, and time. Any intermediary can refuse service. Fees, which range from cents per card transaction to tens of dollars per international wire, exceed the price of the bandwidth being bought by many orders of magnitude.

### 7.3 Blockchain Payments

Bitcoin [19] showed that value can be transferred between parties without a trusted intermediary. Users generate their own key pairs, and transactions are authorized by signatures. Payments are unforgeable and, after a reasonable number of confirmations, irreversible. Decentralized cryptocurrencies are what make an incentivized, trustless overlay network possible at all.

Transaction fees remain the obstacle. Fees on Bitcoin and Ethereum have at times risen to several dollars per transaction, and even at their lowest they dwarf the price of a packet. Solana's fees are far lower, a small fraction of a cent, but as [Section 7.6](#76-transaction-costs-on-solana) shows, one fee still buys megabytes of bandwidth. No public blockchain can carry a payment per packet. Micropayments have to be built as a second layer on top of occasional on-chain settlement.

### 7.4 Probabilistic Micropayments

The idea of probabilistic payment predates blockchains. Wheeler [24] proposed it in 1996 and Rivest [25] applied it to electronic micropayments in 1997: instead of paying one cent a hundred times, hand over a hundred lottery tickets that each have a one percent chance of paying one dollar. The recipient receives the right amount on average, and only winning tickets need to be settled.

Pass and shelat [23] showed how to do this on a decentralized currency without a trusted party. In their MICROPAY1 scheme, the sender first deposits funds in escrow. For each payment, the recipient picks a random number and sends a commitment to it. The sender picks its own random number and signs a ticket containing that number, the recipient's commitment, and the payment details. The ticket wins if a function of the two random numbers falls below a threshold. Neither party can bias the outcome: the sender does not know the recipient's number when it signs, and the recipient is bound to its number by the commitment.

A sender could cheat by issuing tickets against the same escrow to many recipients at once, or by withdrawing the escrow as soon as a winning ticket appears. MICROPAY1 addresses this with a **penalty escrow**, a second deposit that is destroyed if the sender is caught overspending. Later variants of the scheme introduce a trusted party to perform validation. A smart contract platform makes that party unnecessary, because the validation can be performed by on-chain code.

Chiesa et al. [26] extended the approach with zero-knowledge proofs to obtain decentralized anonymous micropayments.

### 7.5 Payment Scheme

In addition to the requirements of [Section 7.1](#71-payment-requirements), the implementation must satisfy three more:

- **Reusability.** Issuing a ticket must not require an on-chain transaction.
- **No profitable double spending.** Overspending must be prevented or made unprofitable.
- **Low computational cost.** Creating and checking a ticket must cost much less than the bandwidth it pays for.

The last of these is the binding constraint. Verifying a ticket costs at least one signature verification, because the sender must prove to the recipient both the terms of the ticket and that the sender's account has funds locked to back it. A signature verification per packet is too expensive. A ticket therefore pays for a batch of packets, and between tickets the two parties run a small **balance of trade**: one side is briefly ahead of the other. The balance must be kept small enough that neither side gains by disconnecting. [Section 7.9](#79-balance-of-trade) returns to this.

The payment scheme is a pseudonymous probabilistic micropayment scheme in the style of MICROPAY1. It resists front-running and parallel spending without a trusted party by using a Solana program and a slashable penalty deposit. It works as follows.

**Deposits.** A customer creates two token accounts controlled by the payment program through program-derived addresses: a **ticket fund**, from which winning tickets are paid, and a **penalty escrow**, which is burned if the customer overspends. Withdrawals from either are time-locked. The customer must announce a withdrawal and wait before completing it, so that a customer cannot empty the accounts upon seeing a winning ticket about to be redeemed. Each deposit has two keys. The **ticket key** signs tickets and can do nothing else. The **owner key** alone can withdraw. A customer can therefore keep the ticket key wherever tickets have to be signed, while the key that can remove the deposit stays somewhere safer.

**Tickets.** Before service begins, the seller sends the customer a hash commitment to a random number. The customer signs tickets with an Ed25519 key. Each ticket names the seller, the face value, the win probability, a nonce, the seller's commitment, and a validity window. The customer sends tickets to the seller off-chain as service is delivered.

**Verification.** The seller checks each ticket locally: the signature is valid, the terms are acceptable, and the customer's ticket fund and penalty escrow on Solana are adequately funded. The seller can also determine locally whether the ticket is a winner, since the seller knows its own random number.

**Redemption.** The seller submits a winning ticket to the payment program in a Solana transaction. The program verifies the ticket and transfers the face value from the customer's ticket fund to the seller. If the ticket fund cannot cover the ticket, the seller receives whatever remains and the customer's penalty escrow is burned. The unpaid remainder is not forgiven. It is recorded as a **claim** against the deposit, payable from any tokens that later reach the ticket fund, and nothing can be withdrawn from the deposit while a claim is outstanding.

**Decay.** The redeemable value of a winning ticket begins to decline at a time stated in the ticket. Sellers therefore redeem promptly, which gives every seller an up-to-date view of how fast a customer's funds are being drawn down.

Two properties of Solana shape the implementation.

First, a Solana program verifies Ed25519 signatures by way of the built-in Ed25519 program: the redeeming transaction includes an instruction asking that program to check the customer's signature, and the payment program inspects the transaction to confirm that the check covered the right key and message. The seller's authorization does not need a second ticket signature, because the seller signs the redeeming transaction itself.

Second, Solana programs are upgradeable by default. Whoever holds a program's upgrade authority can replace its code, and with it the rules governing every deposit. No person or organization should have that power over customer funds, and no one should be in a position to be coerced into using it. The upgrade authority of the payment program is revoked when it is deployed. New versions are deployed as new programs, and client software can support several versions at once.

The full protocol is in [Appendix D](#appendix-d-payment-protocol-and-definitions).

### 7.6 Transaction Costs on Solana

The figures in this section describe Solana at the time of writing and should be checked against current network parameters before any are relied upon.

A Solana transaction pays a base fee of 5,000 lamports per signature, where one SOL is $10^9$ lamports, plus an optional priority fee priced per unit of computation. Redeeming a ticket involves two signatures: the seller's signature on the transaction and the customer's ticket signature checked by the Ed25519 program. The base cost of a redemption is therefore about 10,000 lamports, or $10^{-5}$ SOL. The computation involved (two or three SHA-256 hashes, one inspection of the transaction's instructions, and one token transfer) fits comfortably within the default compute budget.

Solana also requires every account to hold a minimum balance proportional to its size. This is a refundable deposit, not a fee: it is returned when the account is closed. It matters in two places. The customer's ticket fund and penalty escrow each carry such a deposit for as long as they exist. And each redeemed ticket leaves behind a small receipt account that prevents the same ticket from being redeemed twice. The receipt's deposit is several times larger than the transaction fee, but the receipt can be closed and the deposit recovered once the ticket's validity window has passed.

To put the fee in context, suppose bandwidth is priced at a deliberately high 14 cents per gigabyte ([Appendix E.1](#e1-how-much-will-packets-cost)), so that a one-kilobyte packet costs $1.4 \times 10^{-7}$ dollars. At an illustrative price of 100 dollars per SOL, a redemption costs about a tenth of a cent. That is the price of roughly 7,000 packets, or 7 megabytes. Settling every packet on-chain is out of the question, and so is settling every few seconds of service. But the settlement cost is low enough to change how tickets are tuned. If fees are to consume no more than one percent of a seller's revenue, a winning ticket needs a face value of about 10 cents, which corresponds to well under a gigabyte of traffic at the price above. On a chain where redemption costs tens of cents, the same one-percent target requires face values in the tens of dollars. Lower face values mean that tickets win more often, that a seller's income converges on its expected value sooner, and that a customer can back its tickets with a smaller deposit.

### 7.7 The Token

Payments on the network are made in a single token, referred to here as the Free Speech token with the working symbol SPEECH. It is a fixed-supply token issued under Solana's SPL Token program. The supply is $10^9$ tokens, each divisible into $10^9$ base units. SPL token amounts are unsigned 64-bit integers, so the total supply in base units ($10^{18}$) must fit below $2^{64} \approx 1.8 \times 10^{19}$. Nine decimal places, the same divisibility as SOL, is the most that a billion-token supply allows.

The payment program is not tied to any particular token. It could be configured to use wrapped SOL or a stablecoin, and doing so would be simpler for users, who must otherwise hold SPEECH for payments and SOL for transaction fees. The choice of a dedicated token is made for economic reasons, not technical ones. A dedicated token gives early participants a stake in the network's growth, which helps with the bootstrapping problem that every two-sided network faces. Its price reflects the health of this network alone, where the price of SOL reflects everything built on Solana. And it aligns the long-term incentives of those who hold it with the success of the network. [Appendix E.6](#e6-further-token-details) expands on these points.

The need for SOL is less of a burden than the equivalent need for ETH was on Ethereum. A Solana transaction names a fee payer, which need not be the party whose instruction is being executed. A seller redeeming a ticket pays its own fee from its own SOL, and a service could sponsor fees for customers who hold only SPEECH.

### 7.8 Censorship Resistance

A payment system is only as available as the ledger it settles on. Three features of Solana bear on whether redemptions can be blocked.

**Validators.** Solana assigns each slot to a leader chosen in proportion to stake, on a schedule published in advance. A leader that refuses to include a transaction delays it only until a slot led by a validator that will. If validators holding 90% of stake refused to include payment transactions, redemptions would still succeed, taking on average ten times as long. A harsher form of censorship is possible if validators holding enough stake to control consensus refuse to vote for any block that contains payment transactions. That would require open coordination among a large fraction of stake against a specific application. It is unlikely, but it is a real difference from a proof-of-work chain: stake can be bought, and a well-funded adversary could in principle buy enough of it. As [Section 6.2](#62-selection-of-proof-type) explains, the consequence would be a loss of payment availability, not a loss of anonymity.

**Client access.** Most Solana users reach the network through a small number of commercial RPC providers. A provider can decline to forward transactions that invoke a particular program, and can be ordered to. This is a more practical censorship point than the validator set. The defense is that RPC providers are not part of consensus: a client can send transactions directly to upcoming leaders, can use any of many providers, and can reach a provider through the network's own proxy chains.

**Outages.** Solana has suffered several outages lasting hours. The payment scheme tolerates these, because tickets are exchanged off-chain and only redemption needs the chain. The decay schedule of [Section 7.5](#75-payment-scheme) must be generous enough that an outage does not destroy the value of tickets waiting to be redeemed, and the program should measure decay in a way that does not penalize sellers for time during which the chain produced no blocks.

### 7.9 Balance of Trade

Because a ticket pays for a batch of packets, one party is always slightly ahead. Consider two anonymous participants, Alice and Bob. Bob performs a task for which he charges $x$, and Alice pays him once every $y$ tasks. Neither has any prior reason to trust the other. Can they cooperate?

They can, if each has paid a setup cost for the relationship that exceeds the amount at risk: $S_{\text{Alice}} > xy$ and $S_{\text{Bob}} > xy$. Running off with the money or the work then costs more than it gains, unless the total work Alice wanted, or the total work Bob could do, was no more than $xy$ to begin with. Setup costs of this kind exist on the network: a seller must produce Medallions, and a customer must find, verify, and connect to each seller in a chain. These are large enough to support imbalances on the order of a thousand packets. Sellers generally pay the higher setup cost, and customers know better than sellers how much work they will need, so the network has customers pay in advance.

### 7.10 Anonymity

The scheme as described is pseudonymous in the same way ordinary Solana transactions are. Deposits and redemptions are public, including the amounts and both account addresses. A redemption reveals that a particular customer account paid a particular seller account.

The client reduces what can be learned from this with standard wallet techniques. Payment keys are separate from node identity keys. Keys are derived hierarchically from a single root, so that a customer can fund many unlinkable deposit accounts and use each with only one seller or for only a short time.

Stronger privacy requires breaking the link between the source of a customer's funds and the deposit account that spends them. Solana provides the pieces from which such mechanisms are built, including system calls for elliptic-curve pairing operations that make on-chain verification of succinct zero-knowledge proofs affordable, and a confidential-transfer extension to the token program that conceals amounts though not participants. Mixing constructions such as Möbius [33] protect against outside observers and malicious senders but not against malicious recipients. Protection against every party, including the recipient, requires zero-knowledge techniques along the lines of [26]. Integrating one of these into the payment program is future work.

## 8. Bandwidth Mining

This section specifies the behavior of relays and proxies and describes how they are chained together to provide uncensorable, anonymous web browsing.

```mermaid
flowchart LR
  C((Customer)) --> R1[/Relay 1/] --> R2[/Relay 2/] --> P[Proxy] --> W[Website]
```

*Figure 2. A three-Peddler chain routing traffic for a customer.*

### 8.1 Specification for the Sale of Bandwidth

A relay does the following:

- Maintains one or more connections, each with its own encryption key.
- Checks every ticket it receives and redeems the winners.
- Monitors the balance of trade on each connection and disconnects if it exceeds a declared limit.
- Receives data on any open connection and decrypts it at message boundaries.
- Processes each decrypted message:
  - Forwards non-control segments to the connection named in the message.
  - Acts on control segments:
    - **Dummy Data.** Discard this segment.
    - **Burn at Rate.** Send data over a connection at a fixed rate, queueing packets and generating filler as needed to hold the rate.
    - **Ratchet Ticket.** Pass a ticket to the peer from which this segment arrived.
    - **Initiate Connection.** Establish a new connection. Used during setup and to recover from a disconnection.
    - **Initial Web Connection** (proxies only). Open a TLS connection to the named host. To support whitelists, the host must be given by name and not as a raw IP address.

The Market does not require proof-of-work of a relay in order to carry traffic once a chain is established: a chain runs over service connections, which outlast the positions of the Peddlers they join ([Section 5.9](#59-regeneration-and-handover)). Whether to go on using a seller that no longer holds a position is the customer's choice. Combined with the use of WebRTC for all connections, this leaves open the possibility of lightweight relays, including relay code that runs in a web page and lets a site earn revenue from its visitors' spare bandwidth.

[Appendix G](#appendix-g-wire-protocol) specifies how these operations are encoded. Two points there are worth stating here. All traffic moves in cells of one fixed size, so a relay cannot tell data from control segments addressed to another relay, or either from filler. And Ratchet Ticket is how a customer pays a relay through the relay after it: the ticket reaches its recipient only by coming back across the link the recipient is being paid to forward on, so a relay paid in this way is paid only while its forwarding works.

### 8.2 Guard Nodes and Bandwidth Burning

The relay to which a customer connects directly holds an important piece of information: the customer's IP address. Customers will want to expose this to as few parties as possible. The reference client therefore selects a first hop at random through the Market, as it selects every seller, and then keeps it: across sessions, and across the seller's regenerations, for as long as the seller continues to show a current position under the continuity key the client first learned ([Section 5.9](#59-regeneration-and-handover)). A first hop kept in this way is called a **guard**. A guard must be a Peddler the customer can connect to directly ([Appendix G.2](#g2-links)), so guards are drawn from the directly reachable part of the Market. If a fraction $q$ of honest Peddlers is directly reachable and an attacker makes all of its own Peddlers so, the attacker's share of that part is larger than its share of the whole by a factor of up to $1/q$.

Keeping a guard does not improve an attacker's odds. The guard was drawn at random, so it belongs to the attacker with a probability fixed by the attacker's share at the time of the draw, and that figure does not change with time. A customer that drew a new first hop for every session would give the attacker a fresh chance at each draw, and would eventually show its IP address to a compromised relay. An attacker that does hold a customer's guard must keep computing Medallions to remain eligible for the role.

The first hop is also ideally placed to mount timing attacks ([Appendix B.1](#b1-collusion-attacks-on-chains)). To prevent them, privacy-conscious customers should use **bandwidth burning**: paying the second hop to send data to the customer at a fixed rate regardless of actual use. The customer's traffic volume is then uncorrelated with activity, which defeats timing attacks by any adversary that cannot also observe the traffic entering the far end of the chain.

To help customers who need to evade detection ([Appendix B.3](#b3-firewall-circumvention)), bandwidth burning also supports variable rates that follow the statistical profile of popular WebRTC applications.

### 8.3 Chaining

Customers who want anonymous Internet access use the operations above to build chains: the customer connects to a first relay, instructs it to open a connection to a second, and so on to a proxy, with traffic encrypted in layers so that each hop can read only the instructions addressed to it. The key exchange with each hop and the layering are specified in [Appendix G.4](#g4-sessions) and [Appendix G.5](#g5-relay-cells). The length of a chain is the customer's choice. [Appendix B.1](#b1-collusion-attacks-on-chains) analyzes what each length protects against.

## 9. Performance Scaling

### 9.1 Algorithmic Performance

The protocol has three parts: payments, chains, and the Market.

Payments scale with Solana. Most payment activity never touches the chain, since only winning tickets are redeemed, and the rate of redemption is a tunable function of face value and win probability. Solana's transaction capacity is large enough that redemptions from even a very successful network would be a small share of it.

Chains are sequences of bandwidth sellers. Their performance depends on the sellers chosen and on the length of the chain, and is independent of the size of the network.

The Market is based on Chord. The number of connections a Peddler maintains grows as $O(\log n)$, to a maximum of 256. A lookup takes $O(\log n)$ hops. These costs rise slowly with network size and are not expected to become significant.

### 9.2 Allocation of Scarce Resources

The network is built around a token so that price discovery can handle changes in the balance between buyers and sellers. If relays are in short supply, customers bid against one another for access, and the higher price draws in new sellers. If relays are in oversupply, prices fall and some leave until prices recover. In neither case does every customer receive uniformly poor service.

### 9.3 Real-World Performance

The software does not yet exist, so there are no measurements to report. The following will be measured and published when it does:

1. Chain setup time as a function of Market size.
2. Market join time as a function of Market size.
3. The speed at which price adjusts to scarcity and abundance.
4. The compute units and fees consumed by ticket redemption on Solana.
5. The variance of seller income under candidate ticket parameters.
6. The overlap a Peddler needs in order to hand over to a new position, and the share of chains that survive a regeneration.

## 10. Building Blocks

### 10.1 WebRTC

WebRTC [31] was designed for real-time communication between web browsers. It includes mature implementations of NAT and firewall traversal. Using it as the network transport, in place of custom TCP and UDP code, provides those implementations at no cost and makes the network's traffic resemble ordinary web traffic.

### 10.2 NaCl

NaCl [30] is a cryptography library by Bernstein, Lange, and Schwabe that provides a small set of high-level, hard-to-misuse operations. It is the source of the cryptographic primitives used off-chain, with one exception: the wide-block cipher that layers relay cells ([Appendix G.5](#g5-relay-cells)). Its signature scheme is Ed25519, the scheme Solana uses, so tickets and Medallions can be signed and verified with the same code on and off the chain.

### 10.3 Solana

Solana [6, 35] is a proof-of-stake blockchain with a native currency (SOL) and general-purpose on-chain programs. It orders transactions using a verifiable sequence of hashes called proof of history and produces a block roughly every 400 milliseconds. Programs are stateless: all state lives in accounts that are passed to a program when it is invoked. An account can be owned by a **program-derived address**, an address with no private key over which only the deriving program has authority. This is how the payment program holds customer deposits. Tokens are issued and transferred through the shared SPL Token program, which the payment program calls to move and burn funds.

## 11. Future Work

Some of the items in this section are desirable features. Others are capabilities whose release deserves real hesitation. Almost everyone can name cases of power used for oppression and cases of power used for good. A protocol has no judgment of its own and cannot tell whether it is carrying traffic for a dissident or a criminal.

### 11.1 Proof of Space

As noted in [Section 6.2](#62-selection-of-proof-type), alternative proof types are of real interest, both because of the energy cost of proof-of-work and because the current proof requires a full computer to act as a relay. If disk space could serve as the scarce resource, old phones and similar hardware might participate profitably.

### 11.2 Stake-Assisted Admission

Solana makes it easy to build an on-chain registry in which sellers lock tokens and customers select sellers in proportion to stake. Such a registry would be far simpler than the Market, and it would remove the energy cost of Medallions. [Section 6.2](#62-selection-of-proof-type) explains why it is not the basis of this design. A hybrid may still be worth studying, in which a modest stake supplements proof-of-work as a second cost that a Sybil attacker must bear, without stake alone ever being sufficient to buy position.

### 11.3 Protecting Content Hosts

Earlier systems found that content hosts want the same protections as readers. This is a hard question, because some content is better not freely distributed. Should circumstances call for it, the protocol could be extended to support unsurveilled hosts by joining two chains at a rendezvous node, as in Figure 3.

```mermaid
flowchart LR
  C((Customer)) --> R1[/Relay 1/] --> R2[/Relay 2/] --> X{{Rendezvous}}
  S[Service] --> R4[/Relay 4/] --> R3[/Relay 3/] --> X
```

*Figure 3. A rendezvous node relaying between a service and a customer.*

### 11.4 Securing Solana Traffic

Every node needs information from Solana: block hashes to verify Medallions, account balances to verify tickets, and a way to submit redemptions. As [Appendix B.3](#b3-firewall-circumvention) discusses, the way a client obtains this information can identify it as a user of the network. Carrying Solana queries over the network's own chains is the natural remedy. It raises a difficulty, since a customer would be relying on the parties it pays for information about payments. Requiring agreement among several independently chosen proxies is one approach. This is planned but is not part of the initial design.

### 11.5 Non-Interactive Tickets

Replacing the seller's per-ticket commitment with a verifiable random function would remove a round of communication from ticket issuance. [Appendix E.7](#e7-verifiable-random-functions) describes the idea and what it would require on Solana.

### 11.6 The Network as a Platform

Once the core system exists, features supporting the following uses could greatly increase the bandwidth carried by the network:

1. APIs that let websites interact with the network directly and accept its token.
2. File storage and static website hosting on the network.
3. File sharing.
4. Email and messaging.
5. Arbitration and moderation services.

## References

1. D. L. Salamon, G. Simonsson, B. J. Fox, J. Freeman, and B. Vohaska, with S. F. Bell and S. Waterhouse. "Orchid: Enabling Decentralized Network Formation and Probabilistic Micro-Payments." Version 0.9.2, Orchid Labs, May 2018.
2. D. L. Chaum. "Untraceable electronic mail, return addresses, and digital pseudonyms." *Communications of the ACM* 24(2), 1981.
3. J. R. Douceur. "The Sybil attack." *International Workshop on Peer-to-Peer Systems (IPTPS)*, 2002.
4. A. Back. "Hashcash: A denial of service counter-measure." 2002.
5. I. Stoica, R. Morris, D. Karger, M. F. Kaashoek, and H. Balakrishnan. "Chord: A scalable peer-to-peer lookup service for Internet applications." *ACM SIGCOMM Computer Communication Review* 31(4), 2001.
6. A. Yakovenko. "Solana: A new architecture for a high performance blockchain." Whitepaper, 2018.
7. S. Josefsson and I. Liusvaara. "Edwards-Curve Digital Signature Algorithm (EdDSA)." RFC 8032, 2017.
8. R. Dingledine, N. Mathewson, and P. Syverson. "Tor: The second-generation onion router." *USENIX Security Symposium*, 2004.
9. S. Chen, R. Wang, X. Wang, and K. Zhang. "Side-channel leaks in web applications: A reality today, a challenge tomorrow." *IEEE Symposium on Security and Privacy*, 2010.
10. G. Danezis. "The traffic analysis of continuous-time mixes." *Privacy Enhancing Technologies Workshop*, 2004.
11. D. Brumley and D. Boneh. "Remote timing attacks are practical." *Computer Networks* 48(5), 2005.
12. T. Locher, P. Moor, S. Schmid, and R. Wattenhofer. "Free riding in BitTorrent is cheap." *Workshop on Hot Topics in Networks (HotNets)*, 2006.
13. E. Heilman, A. Kendler, A. Zohar, and S. Goldberg. "Eclipse attacks on Bitcoin's peer-to-peer network." *USENIX Security Symposium*, 2015.
14. L. Wang and J. Kangasharju. "Real-world Sybil attacks in BitTorrent mainline DHT." *IEEE GLOBECOM*, 2012.
15. N. Borisov, G. Danezis, P. Mittal, and P. Tabriz. "Denial of service or denial of security?" *ACM Conference on Computer and Communications Security*, 2007.
16. C. Egger, J. Schlumberger, C. Kruegel, and G. Vigna. "Practical attacks against the I2P network." *International Symposium on Research in Attacks, Intrusions, and Defenses (RAID)*, 2013.
17. P. Zave. "Reasoning about identifier spaces: How to make Chord correct." *IEEE Transactions on Software Engineering* 43(12), 2017.
18. P. Maymounkov and D. Mazières. "Kademlia: A peer-to-peer information system based on the XOR metric." *International Workshop on Peer-to-Peer Systems (IPTPS)*, 2002.
19. S. Nakamoto. "Bitcoin: A peer-to-peer electronic cash system." 2008.
20. M. Abadi, M. Burrows, M. Manasse, and T. Wobber. "Moderately hard, memory-bound functions." *ACM Transactions on Internet Technology* 5(2), 2005.
21. A. Biryukov and D. Khovratovich. "Equihash: Asymmetric proof-of-work based on the generalized birthday problem." *Ledger* 2, 2017.
22. S. Dziembowski, S. Faust, V. Kolmogorov, and K. Pietrzak. "Proofs of space." *Annual Cryptology Conference (CRYPTO)*, 2015.
23. R. Pass and a. shelat. "Micropayments for decentralized currencies." *ACM Conference on Computer and Communications Security*, 2015.
24. D. Wheeler. "Transactions using bets." *International Workshop on Security Protocols*, 1996.
25. R. L. Rivest. "Electronic lottery tickets as micropayments." *International Conference on Financial Cryptography*, 1997.
26. A. Chiesa, M. Green, J. Liu, P. Miao, I. Miers, and P. Mishra. "Decentralized anonymous micropayments." *EUROCRYPT*, 2017.
27. J. Poon and T. Dryja. "The Bitcoin Lightning Network: Scalable off-chain instant payments." 2016.
28. S. Micali, M. Rabin, and S. Vadhan. "Verifiable random functions." *IEEE Symposium on Foundations of Computer Science*, 1999.
29. S. Goldberg, L. Reyzin, D. Papadopoulos, and J. Včelák. "Verifiable Random Functions (VRFs)." RFC 9381, 2023.
30. D. J. Bernstein, T. Lange, and P. Schwabe. "The security impact of a new cryptographic library." *LATINCRYPT*, 2012.
31. World Wide Web Consortium. "WebRTC: Real-time communication in browsers." W3C Recommendation.
32. K. P. Dyer, S. E. Coull, T. Ristenpart, and T. Shrimpton. "Peek-a-boo, I still see you: Why efficient traffic analysis countermeasures fail." *IEEE Symposium on Security and Privacy*, 2012.
33. S. Meiklejohn and R. Mercer. "Möbius: Trustless tumbling for transaction privacy." *Proceedings on Privacy Enhancing Technologies*, 2018.
34. D. R. Hofstadter. *Metamagical Themas: Questing for the Essence of Mind and Pattern.* Basic Books, 1985.
35. Solana documentation. https://solana.com/docs
36. I. Goldberg, D. Stebila, and B. Ustaoglu. "Anonymity and one-way authentication in key exchange protocols." *Designs, Codes and Cryptography* 67(2), 2013.
37. A. Keränen, C. Holmberg, and J. Rosenberg. "Interactive Connectivity Establishment (ICE): A Protocol for Network Address Translator (NAT) Traversal." RFC 8445, 2018.
38. R. Jesup, S. Loreto, and M. Tüxen. "WebRTC Data Channels." RFC 8831, 2021.
39. A. Langley, M. Hamburg, and S. Turner. "Elliptic Curves for Security." RFC 7748, 2016.
40. J. Klensin. "Internationalized Domain Names for Applications (IDNA): Definitions and Document Framework." RFC 5890, 2010.
41. libp2p project. "WebRTC Direct" transport specification. https://github.com/libp2p/specs
42. P. Crowley, N. Huckleberry, and E. Biggers. "Length-preserving encryption with HCTR2." IACR Cryptology ePrint Archive, Report 2021/1441, 2021.

---

## Appendix A: Auctions

A price-sensitive customer can be exploited by an attacker who offers very low prices. Consider a customer who buys a chain of length four on a lowest-bid basis. An attacker who knows this sets its prices to the minimum and is selected for each position in the chain far more often than its share $a/n$ of the Market would suggest.

To prevent this, a customer selects a random subset of sellers, then selects its providers at random from among the affordable chains of the required length that can be formed from that subset. An attacker must then be lucky twice: in where its Peddlers fall in the Market, and in how its prices compare with those of the other randomly selected sellers. Ordinary market behavior survives this constraint. A seller can still raise or lower demand for its service by changing its price.

This appendix examines the strategies open to a privacy-minded buyer and explains the choice.

### A.1 Simplified Model

The full Market is not needed to evaluate auction strategies. Assume the following about the participants:

1. **Sellers** hold bandwidth slots and want only to maximize earnings from them.
2. **Attackers** control $a \geq 2$ sellers. Their only goal is to have one buyer purchase more than one slot from sellers they control. That is a successful attack.
3. **Buyers** want three slots from three different sellers, at the lowest price consistent with not being attacked.

Assume further that every buyer has a current list of all Medallion holders and their prices. Ignore the distinction between relays and proxies, and ignore whitelists and other capability filters.

The game proceeds as follows:

1. **Setup.** The buyers' strategy is disclosed to all sellers and attackers. The sellers' strategy, which may depend on the buyers', is disclosed to the attackers.
2. **Phase one.** Sellers choose prices. Those prices are revealed to the attackers, who then choose theirs.
3. **Phase two.** All prices are revealed to the buyers. Buyers, in random order, each select up to three available offers.
4. **Phase three.** Sellers and attackers are paid their offer price by each buyer who selected them. A buyer who obtained three slots without being attacked receives a buyer-specific benefit, less the price paid. An attacker who succeeded against a buyer receives a buyer-specific bounty.

The buyer moves first by design, because the buyer's needs are the least like those of an ordinary market participant.

Disclosing the buyer's strategy to the attacker may seem pessimistic. It is realistic. A motivated attacker whose first attempt fails still learns roughly what a buyer pays, for example by cataloging the IP addresses and prices of all sellers and then watching the buyer's connection to see which seller it used as a first hop. Over time such leakage reveals the strategy. It is safest to assume the attacker has it from the start.

**Success criteria.** A good strategy is judged on three things:

1. **Security.** The customer is as well protected as a fixed budget and chain length allow.
2. **Stability.** No member of any of the three groups can do better by changing strategy unilaterally.
3. **Economic compatibility.** A seller can raise and lower its price to adjust the number of orders it receives, so that ordinary profit-maximizing methods apply.

Stability deserves emphasis. It is tempting to propose group-level strategies in which the members of a group cooperate for their common good, such as sellers agreeing on a minimum price when supply exceeds demand. (Hofstadter calls reasoning of this kind superrationality [34].) In a fully anonymous distributed market such agreements are not stable, because any member profits by defecting. They are not considered here.

The analysis also works out explicitly how an attacker should behave to exploit each buyer strategy. There is no other way to bound the security of a strategy.

### A.2 Selection Attacks

Consider a perfectly cautious buyer with an unlimited budget and no information beyond the list of sellers. Such a buyer can do no better than uniform random selection. With that strategy, the probability that two given slots both go to the attacker is about $(a/n)^2$. This is the best achievable, so a strategy that holds the attacker to these odds is called secure. An attack in this setting is any method by which the attacker raises its chance of success above that level.

### A.3 Candidate Strategies

A running example is used throughout. Three honest sellers each offer one slot, at prices 2, 4, and 6. The buyer wants three slots and has a total budget of 12. The attacker controls two sellers and chooses their prices after seeing the others.

**Lowest price.** If the buyer takes the cheapest offers, the attacker prices at zero. In the example the attacker's two sellers are the two cheapest and are certain to be chosen. The attack succeeds with probability 1.

**Price-weighted random.** Suppose the buyer selects at random with a weight that decreases with price. Take $f(p) = \min(1, 1/p^2)$ as the weight. The attacker again prices at zero, so each of its sellers has weight 1 while the honest sellers have weights $1/4$, $1/16$, and $1/36$. The attacker holds $288/337 \approx 85\%$ of the total weight, and a draw of three distinct sellers includes both attacker sellers about 95% of the time. This is barely better than lowest price.

**Random selection from affordable sellers.** Suppose the buyer selects uniformly among sellers charging at most one third of its budget, here 4. The attacker picks any two prices at or below that limit. The eligible sellers are the attacker's two and the honest sellers at 2 and 4. Of the four possible triples, two contain both attacker sellers. The attack succeeds with probability $1/2$.

**Random selection subject to total cost.** Suppose the buyer selects uniformly among all triples of sellers whose total price is within budget. The attacker now wants to maximize the number of affordable triples that contain both of its sellers and minimize the number that contain one or none. Its best choice in the example is to price at 1 and just above 4, say 4.1. Eight triples are affordable:

| Triple | Total | Attack |
|---|---|---|
| 1, 2, 4 | 7 | no |
| 1, 2, 6 | 9 | no |
| 1, 4, 6 | 11 | no |
| 2, 4, 4.1 | 10.1 | no |
| 2, 4, 6 | 12 | no |
| 1, 2, 4.1 | 7.1 | yes |
| 1, 4, 4.1 | 9.1 | yes |
| 1, 4.1, 6 | 11.1 | yes |

The attack succeeds with probability $3/8$. An exhaustive search over attacker prices in steps of 0.1 finds nothing better. Note what the price of 4.1 accomplishes: it is high enough to crowd honest combinations out of the budget, so that three of the four affordable triples containing 4.1 are attacks. Even so, this strategy does better than the previous one, which discarded the seller at 6.

**Normalizing by seller.** Could the buyer do better by biasing the sample so that no seller is underrepresented? Suppose the buyer first picks a seller uniformly and then picks uniformly among the affordable triples containing that seller. The attacker exploits this by making one of its sellers rare. Pricing at 1 and 6.1, the seller at 6.1 is affordable only in triples that also contain the attacker's other seller, and normalization gives those triples extra weight. The attack succeeds with probability $19/50 = 38\%$, more than under uniform selection.

**Normalizing by pair.** The same happens if the buyer normalizes over pairs of sellers. Picking a pair uniformly and then a triple containing it, with the attacker again at 1 and 6.1, the attack succeeds with probability $11/27 \approx 41\%$.

### A.4 Stability

**Lowest price** is stable with respect to price, since nothing is cheaper. It is not stable with respect to security. Buyers who care about security will switch, presumably to random selection subject to total cost.

**Random selection subject to total cost** is the reverse. It is stable with respect to security and not with respect to price: buyers who do not care about security will use lowest price.

The claim that it is stable with respect to security may be surprising. Could a buyer who understands how the attacker exploits this strategy design a better one? The Market does not prevent an attacker from inferring buying strategies, and a buyer cannot know how much the attacker has inferred about any alternative. For a sufficiently cautious buyer, the strategy that performs best under worst-case assumptions is the stable one.

The coexistence of the two populations helps both. An attacker has to divide its resources between exploiting lowest-price buyers and exploiting random-selection buyers, and whatever it does to optimize against one group makes it less effective against the other.

### A.5 Economic Compatibility

Lowest price is the textbook case and is fully compatible with ordinary seller behavior.

Random selection subject to total cost is also compatible, though this is less obvious. Buyers do not all have the same budget. Across a population of buyers with varied budgets, a seller that raises its price falls out of the affordable set for more of them, and a seller that lowers its price falls into the affordable set for more of them. Demand as a function of price has the familiar downward slope, and a seller can adjust its order volume by adjusting its price in the usual way.

### A.6 Conclusion

Random selection subject to total cost is the strategy used by the reference client.

A purely random method is chosen because the attacker is assumed to know the buyer's strategy and to set its prices after honest sellers have set theirs. Under those assumptions, a biased sample at best accomplishes nothing and at worst gives the attacker a lever. The approach taken here is to make the set of options as large as possible and choose from it uniformly.

This costs buyers more than a conventional auction would. The premium is the price of security. As the examples show, it is easy to pay less by leaving oneself open to attack.

## Appendix B: Attacks and Security

### B.1 Collusion Attacks on Chains

This section examines what an attacker can infer or deduce by controlling or monitoring several relays or ISPs. Under the assumption that relays and proxies are selected at random, and therefore that their ISPs are too, it gives the probability that each attack is possible at each chain length.

**Information available to individual relays and proxies.** Because of the structure of IP networking and the use of on-chain payments, a relay or proxy *and its ISP* learn:

- The IP addresses of all machines it is connected to.
- The size, timing, and number of the packets it forwards.
- The public key that signs the tickets paying it.
- The contents of any control segments addressed to it.

A proxy and its ISP also learn:

- The hostname of the webserver and the plaintext portions of the TLS handshake.

**Potential parties to a collusion.** The following roles have access to customer information and so might collude or be monitored:

- **ISP.** The ISP of a customer, relay, proxy, or webserver. Untrustworthy with probability $s$.
- **Website.** The webserver to which the proxy connects. Untrustworthy with probability $w$.
- **Relay $i$.** The $i$-th relay in the chain. Untrustworthy with probability $r/n$.
- **Proxy.** Untrustworthy with probability $x/n$.

Here $n$ is the number of Peddlers, and $r$ and $x$ are the numbers of attacker-controlled relays and proxies. They are separated because an attacker cannot change its total computation but can choose how to divide it between relays and proxies.

**Types of attack.** The goal of a collusion is to link a specific customer to a specific connection to a website. There are three ways:

- **Relation.** The attacker *deduces* that a customer is talking to a website because it observes enough points along the route.
- **Timing.** The attacker *infers* that a customer is talking to a website by controlling or observing the timing of packets.
- **Unburning.** The attacker performs a timing attack despite the customer's use of bandwidth burning.

In the tables below, an "x" marks a participant in the collusion, and the last three columns give the probability that the collusion exists and suffices for each kind of attack. Rows where no attack is possible are omitted, as are rows with unnecessary participants and rows for a more sophisticated attack where a simpler one is available.

**Ordinary Internet access: no relays, no proxy.** The network is not involved here. The case is included as a baseline.

| ISP | Website | P(Relate) | P(Timing) | P(Unburn) |
|:-:|:-:|:-:|:-:|:-:|
| x |   | $s$ | | |
|   | x | $w$ | | |

**VPN.**

| ISP | VPN | Website | P(Relate) | P(Timing) | P(Unburn) |
|:-:|:-:|:-:|:-:|:-:|:-:|
|   | x |   | $g$ | | |
| x |   | x | $sw$ | | |

Here $g$ is the probability that the VPN provider is monitored or is cooperating with an adversary. It may change over time in ways that are hard to model, including as a result of the customer's own use of the VPN.

**No relays, one proxy.**

| ISP | Proxy | Website | P(Relate) | P(Timing) | P(Unburn) |
|:-:|:-:|:-:|:-:|:-:|:-:|
|   | x |   | $x/n$ | | |
| x |   | x | $sw$ | | |

The risks resemble those of a VPN. A chain with no relays is equivalent to a VPN whose provider is chosen at random for each session and holds no personal information about the customer.

**One relay, one proxy.**

| ISP | Relay 1 | Proxy | Website | P(Relate) | P(Timing) | P(Unburn) |
|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
|   | x | x |   | $rx/n^2$ | | |
|   | x |   | x | $w(r/n)$ | | |
| x |   | x |   | $s(x/n)$ | | |
| x |   |   | x | | $sw$ | |

Bandwidth burning defeats the timing attack in this configuration. Adding Relay 1 or the proxy to the timing collusion turns it into a relation.

**Two relays, one proxy.**

| ISP | Relay 1 | Relay 2 | Proxy | Website | P(Relate) | P(Timing) | P(Unburn) |
|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
|   | x |   | x |   | $rx/n^2$ | | |
| x |   | x | x |   | $s(rx/n^2)$ | | |
|   | x | x |   | x | $w(r/n)^2$ | | |
| x |   | x |   | x | $sw(r/n)$ | | |
|   | x |   |   | x | | $w(r/n)$ | |
| x |   |   |   | x | | $sw$ | |

Bandwidth burning defeats both timing attacks in this configuration. For the timing attack by Relay 1 and the website, adding Relay 2 or the proxy yields a relation. For the timing attack by the customer's ISP and the website, adding Relay 2 yields a relation.

**Three relays, one proxy.**

| ISP | Relay 1 | Relay 2 | Relay 3 | Proxy | Website | P(Relate) | P(Timing) | P(Unburn) |
|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|:-:|
|   | x | x |   | x |   | $r^2x/n^3$ | | |
|   | x |   | x | x |   | $r^2x/n^3$ | | |
| x |   | x |   | x |   | $s(rx/n^2)$ | | |
|   | x |   | x |   | x | $w(r/n)^2$ | | |
| x |   | x | x |   | x | $sw(r/n)^2$ | | |
|   | x |   |   |   | x | | $w(r/n)$ | |
| x |   |   |   |   | x | | $sw$ | |
|   | x | x |   |   | x | | | $w(r/n)^2$ |
| x |   | x |   |   | x | | | $sw(r/n)$ |

With three relays, every relation requires at least three colluding parties, and bandwidth burning reduces the surviving timing attacks to ones that also require control of Relay 2.

**Active confirmation.** The tables above describe what colluders learn by watching. Two colluding sellers on the same route, separated by sellers they do not control, can also confirm that fact by destroying the route: one corrupts a cell and the other sees the corruption arrive ([Appendix G.5](#g5-relay-cells)). For Relay 1 and the proxy this turns their separate observations into a relation with probability $rx/n^2$ at any chain length, and bandwidth burning does not prevent it. Unlike every entry in the tables, it cannot be done silently or repeatedly. It ends the route, the customer can tell where the route broke, and the reference client responds by replacing the sellers on each side of the break. A customer for whom a single confirmed route is unacceptable has no defense in chain length alone against an attacker holding both its guard and its proxy, which is the reason guards are chosen once and kept ([Section 8.2](#82-guard-nodes-and-bandwidth-burning)).

### B.2 TLS Vulnerabilities

TLS is a complicated protocol that receives a steady stream of security fixes. Users delay upgrades, run poorly written software, and misconfigure what they have. A proxy chain does not make a weak TLS connection strong, and it places a stranger, the proxy, on the path of every connection. The client therefore applies sanity checks to the connections it carries.

**Downgrade attacks.** In a downgrade attack, a party on the path manipulates connection setup so that the two ends settle on an obsolete protocol version or a weak cipher. The parameters a server selects are visible in the handshake. The client inspects them and refuses to carry a connection that settles on a version or cipher suite known to be insecure.

**Old browsers and careless applications.** Not all users run current browsers, and some applications, mobile apps especially, omit certificate validation entirely. Where the protocol version exposes the server's certificate chain in the handshake, the client validates the chain independently using a current, well-maintained TLS library, and blocks the connection if validation fails. Recent protocol versions encrypt the certificate, which limits this check to older connections. Those are the connections most in need of it.

### B.3 Firewall Circumvention

The system would be of little use if it served only those who already have free and open Internet access. This section covers features that help users whose Internet access is provided by their adversary.

If an adversary is willing to block all Internet access, no defense is possible. The analysis here assumes that blanket blocking has a cost to the adversary, and it aims to make blocking this network as close to blanket blocking as possible.

**Bootstrapping.** The first thing a firewall operator will try is to compile a list of entry Peddlers and block them. A competent adversary must be assumed to have any list of addresses that is available to customers.

The planned countermeasure is a bootstrapping service that gives out fresh relay addresses in exchange for proof-of-work, so that harvesting the full list is expensive. To make the bootstrapping exchange itself hard to block, it is to be offered over several channels: the web, email, and popular messaging platforms. The user copies a challenge from the client into whichever channel works, and pastes the reply back.

**Deep packet inspection and active probing.** More capable firewalls examine packet contents, compute statistics over packet sizes and timing, and probe suspected servers to identify what they are running. Packet inspection and probing should reveal little. All communication uses WebRTC, which is encrypted, and a customer or an ordinary Peddler has no open port except while a WebRTC connection is being set up. This is how every WebRTC application behaves, so it does not distinguish users of this network. Entry Peddlers are the exception. Each keeps one UDP port on which it accepts new connections, and that port stays silent unless the request proves knowledge of the Peddler's contact record ([Appendix G.2](#g2-links)). A prober that lacks the record gets no answer, and one that has it already knows the address.

**Timing inference.** Statistical analysis is a more serious threat. The sizes and timing of web requests carried over an encrypted stream do not resemble those of a video call, and such differences can be detected [32]. Users in environments where this is likely should use bandwidth burning ([Section 8.2](#82-guard-nodes-and-bandwidth-burning)).

**Disclosure: Solana traffic.** Every client needs data from Solana, and how it gets that data is the most likely weak point. A typical client reaches Solana by making HTTPS and WebSocket requests to an RPC provider. This has one advantage over running a blockchain node with a distinctive peer-to-peer protocol: to a firewall it is ordinary web traffic. It has two disadvantages. The provider's hostname is visible to the firewall, which can ask whether a machine is both talking to a known Solana endpoint and carrying a large volume of WebRTC traffic. And the provider itself sees the client's IP address together with the accounts it asks about, which links an IP address to a deposit account.

Peddlers face a related issue. Verifying Medallions requires recent block hashes, and verifying tickets requires account balances. Solana does not yet have a widely deployed light client, so a Peddler that does not run a full node is trusting its source of chain data. Peddlers should cross-check block hashes with their neighbors and draw on more than one source.

Hardening this is not part of the initial design. [Section 11.4](#114-securing-solana-traffic) describes the plan.

### B.4 Attack Analysis and Attacker Stories

**Oppressive web applications.** *Goal: identify the IP addresses of all relays and proxies in order to block them.*

A Peddler has about $\log_2 n$ forced connections. An attacker learns that many addresses each time it completes a Medallion and joins. After $c$ such joins it expects to have learned a fraction

$$1 - \left(1 - \frac{\log_2 n}{n}\right)^c$$

of all relay and proxy addresses.

Tor's experience may make this look serious. Tor has on the order of a thousand exit nodes, and their addresses are published, which makes them easy to block. Here the number of exits is expected to be far larger, mainly because whitelists let cautious operators act as proxies. Enumerating them by the method above is a substantial computation that must be repeated as the Market regenerates, and many of the addresses found will be residential. A web application that blocks them is blocking its own users.

**Corporate networks and national firewalls.** *Goal: prevent users of your network from using this one.*

[Appendix B.3](#b3-firewall-circumvention) covers the relevant features. The outlook for this attacker is poor. Use of the network appears as WebRTC connections carrying a fixed rate of data. Customers have no open ports to probe, an entry Peddler's port does not answer a prober, and there is no stable list of addresses to block.

**Passive monitoring and inference, possibly with Sybil attacks.** *Goal: identify customer IP addresses and the websites they visit.*

[Appendix B.1](#b1-collusion-attacks-on-chains) covers this class. The outlook for this attacker is also poor. Occupying several positions in a customer's chain requires possessing, and dedicating to the attack, a large share of the computation behind the whole Market.

**Small-scale disruption.** *Goal: cause as much trouble as possible on a limited budget.*

Readers with a security background are invited to analyze this case: given a budget on the order of 10,000 dollars, how much of the network can be disrupted?

*Attacking chains.* An attacker acting as a relay can drop packets, serve slowly, serve erratically, or disconnect. In each case the customer replaces the node, and the result is a minor inconvenience spread across customers. Dropped packets can also cost an honest relay its place: when a packet goes missing between A and B, the customer may be unable to tell whether A failed to send it or B is lying about not receiving it, and replaces both.

*Attacking the Market.*

- Implementing the joining protocol incorrectly. This is not an attack. The attacker is simply paying other Peddlers to forward its packets.
- Joining the Market and then refusing to supply routing tables or forward packets. This adds routing work to about $\log_2 n / n$ of lookups until the Peddler is disconnected.
- Sitting in the Market while offering no services. Customers' auctions become slightly less efficient, lacking one participant in about $\log_2 n / n$ of cases.

## Appendix C: Medallion Engineering Specification

This appendix gives a more exact definition of a Medallion than [Section 6.3](#63-medallion-specification). Notation follows the Equihash paper [21].

| Symbol | Type | Meaning |
|---|---|---|
| $c$ | u64 | Medallion cycle number: the slot number divided by the cycle length, rounded down |
| $e_c$ | 32 bytes | Solana block hash of the first slot of cycle $c$ that contains a block |
| $sk_m$ | 32 bytes | Ed25519 secret key, chosen at random |
| $pk_m$ | 32 bytes | The corresponding Ed25519 public key |
| $h(y)$ | 32 bytes | SHA-256 digest of $y$ |
| $\mathrm{sig}(sk, r)$ | 64 bytes | Ed25519 signature of $r$ under $sk$ |
| $\mathit{seed}$ | 32 bytes | $h(e_c \parallel pk_m \parallel \mathrm{sig}(sk_m, e_c))$ |
| $\mathcal{F}_{n,k}(x)$ | struct | Equihash solution $\lbrace i_1, \ldots, i_{2^k}\rbrace$ for input $x$ at parameters $(n, k)$ |
| $\mathcal{M}$ | struct | $\lbrace c, e_c, pk_m, \mathrm{sig}(sk_m, e_c), \mathcal{F}_{n,k}(\mathit{seed})\rbrace$ |

Two methods of generation are proposed. The first is non-interactive. It requires only the current cycle's block hash and a key pair. The Equihash step is shown in simplified form.

```text
Algorithm 1: Non-interactive Medallion generation

Prepare:
    sk   <- random 32 bytes
    pk   <- Ed25519 public key of sk
    s    <- sig(sk, e_c)
    seed <- h(e_c || pk || s)

Equihash proof-of-work at difficulty (n, k):
    generate a list of n-bit strings X_i = H'(seed || i)
    use the generalized birthday algorithm to find
        2^k distinct indices i_1 ... i_(2^k) such that
        X_(i_1) xor X_(i_2) xor ... xor X_(i_(2^k)) = 0
        and the Equihash ordering constraints on the indices hold

Return {c, e_c, pk, s, {i_j}}
```

Here $H'$ is the hash function internal to Equihash. A verifier recomputes the seed, checks the signature, checks that $e_c$ is the correct block hash for cycle $c$, and checks the Equihash solution, all of which is fast.

A Peddler holds two Medallions under one key: the founding Medallion $\mathcal{M}_0$, produced for founding cycle $c_0$, and the Medallion for the current cycle. In the founding cycle they are the same. The Peddler's address is $h(\mathcal{M}_0)$, computed over a canonical encoding of the tuple, and its position expires at slot $c_0 \cdot L + R$, where $L$ is the cycle length and $R$ the regeneration interval, both in slots. A verifier checks both Medallions, checks that they carry the same public key, and checks that the position has not expired.

A continuity statement for a position, given a continuity key pair $(pk_g, sk_g)$, is the pair

$$\lbrace \mathrm{sig}(sk_g,\ \text{tag} \parallel c_0 \parallel pk_m),\ \mathrm{sig}(sk_m,\ \text{tag} \parallel pk_g)\rbrace$$

where tag is a fixed domain-separation string. It is checked by customers and plays no part in admission to the Market ([Section 5.9](#59-regeneration-and-handover)).

Two caveats apply to this method. First, Ed25519 verification accepts any signature formed with a valid nonce, so a generator can produce many seeds for one key and one block hash. This gains nothing, because each seed still requires its own proof-of-work, and the same result could be had by generating a new key. Second, a Solana leader has some influence over the hash of the block it produces and learns it slightly before anyone else. The advantage is bounded by the length of a slot, which is small compared with the cycle.

The second method builds on the first by requiring Peddlers already in the Market to take part in creating the Medallion. This turns generation into a challenge-response protocol and can be thought of as a rudimentary proof of elapsed time.

In this method Alice, who wants a Medallion, contacts an entry Peddler, Bob. Bob computes $\mathrm{sig}(sk_{\text{Bob}}, e_c)$ and returns it. If the Market requires more participation, Bob contacts $m$ random Peddlers $p_1, \ldots, p_m$, who each return $\mathrm{sig}(sk_{p_i}, e_c)$ to Alice through Bob. Alice computes the seed with these signatures as additional input and returns the completed Medallion to Bob.

```text
Algorithm 2: Response-oriented Medallion generation

Prepare:
    sk <- random 32 bytes
    pk <- Ed25519 public key of sk
    s  <- sig(sk, e_c)

Interact:
    obtain sig(sk_p1, e_c) ... sig(sk_pm, e_c) from m Market Peddlers
    seed <- h(e_c || pk || s || sig(sk_p1, e_c) || ... || sig(sk_pm, e_c))

Equihash proof-of-work at difficulty (n, k):
    as in Algorithm 1

Return {c, e_c, pk, s, {sig(sk_pi, e_c)}, {i_j}}
```

The interactive method is a proposal and needs further analysis, in particular of how the $m$ Peddlers are chosen so that an attacker cannot supply its own.

## Appendix D: Payment Protocol and Definitions

### D.1 Cryptographic Choices

- **Hash function $h$: SHA-256.** Any secure hash function would serve. SHA-256 is available to Solana programs as a system call at low compute cost, and is universally implemented off-chain.
- **Signature: Ed25519.** This is Solana's native scheme. Programs verify Ed25519 signatures through the built-in Ed25519 program, and the scheme is the one NaCl provides for the network layer.

### D.2 On-Chain Accounts

The payment program uses the following accounts, all at program-derived addresses.

| Account | Derived from | Contents |
|---|---|---|
| Deposit record | the creator's public key | Creator key (the ticket key), owner key, token mint, any pending withdrawal and the slot at which it unlocks, and the total of outstanding claims |
| Ticket fund | the deposit record | A token account from which winning tickets are paid |
| Penalty escrow | the deposit record | A token account that is burned if the creator overspends |
| Receipt | the ticket hash | A marker showing that a ticket has been redeemed, the ticket's expiry slot, the token account it pays to, and any amount still owed on it |

A deposit is opened by a transaction signed with both the creator key and the owner key, and is funded with ordinary token transfers. To withdraw from the ticket fund or the penalty escrow, the holder of the owner key records a withdrawal request, waits a fixed number of slots, and then completes it. The creator key cannot withdraw. The delay must exceed the longest period a seller would reasonably hold a winning ticket before redeeming it.

### D.3 Ticket Definitions

| Field | Type | Meaning |
|---|---|---|
| $\mathit{program}$ | 32 bytes | Address of the payment program, binding the ticket to one program on one cluster |
| $\mathit{creator}$ | 32 bytes | Ed25519 public key of the ticket sender, identifying the deposit |
| $\mathit{recipient}$ | 32 bytes | Solana public key of the ticket recipient |
| $\mathit{rand}$ | 32 bytes | Random value chosen by the recipient and kept secret until redemption |
| $\mathit{randHash}$ | 32 bytes | $h(\mathit{rand})$ |
| $\mathit{nonce}$ | 32 bytes | Random value chosen by the sender |
| $\mathit{faceValue}$ | u64 | Amount paid by a winning ticket, in base units of the token |
| $\mathit{winProb}$ | u64 | Win threshold. The ticket wins with probability $(\mathit{winProb} + 1) / 2^{64}$ |
| $\mathit{decayStart}$ | u64 | Slot at which the redeemable value begins to decline |
| $\mathit{expiry}$ | u64 | Slot after which the ticket cannot be redeemed |
| $\mathit{ticketHash}$ | 32 bytes | $h(\text{tag} \parallel \mathit{program} \parallel \mathit{randHash} \parallel \mathit{recipient} \parallel \mathit{faceValue} \parallel \mathit{winProb} \parallel \mathit{nonce} \parallel \mathit{decayStart} \parallel \mathit{expiry})$, where tag is a fixed domain-separation string |
| $\mathit{creatorSig}$ | 64 bytes | Ed25519 signature of $\mathit{ticketHash}$ under the creator's key |

Decay and expiry are measured in slots and not in wall-clock time, so that a period in which the chain produces no blocks does not erode the value of a ticket. Integer fields are encoded for hashing, and the whole ticket for transmission, as given in [Appendix G.1](#g1-conventions) and [Appendix G.7](#g7-payment-messages).

### D.4 Ticket Generation

Let Alice be the recipient (a bandwidth seller) and Bob the sender (a customer).

1. Alice picks a random 256-bit $\mathit{rand}$, computes $\mathit{randHash}$, and sends it to Bob.
2. Bob chooses $\mathit{nonce}$, $\mathit{faceValue}$, $\mathit{winProb}$, $\mathit{decayStart}$, and $\mathit{expiry}$, guided by Alice's published terms and by current market prices.
3. Bob computes $\mathit{ticketHash}$ and signs it.
4. Bob sends Alice the ticket: every field of [D.3](#d3-ticket-definitions) except $\mathit{rand}$, which Alice already holds.

After a ticket has been issued against a commitment, Alice supplies a fresh commitment for the next one. A commitment must not be reused once the ticket built on it has won, since redemption reveals $\mathit{rand}$.

### D.5 Ticket Verification

On receiving a ticket, Alice does the following without touching the chain:

1. **Checks the terms.**
   - $\mathit{randHash}$ is the commitment she issued.
   - $\mathit{recipient}$ is her own account and $\mathit{program}$ is the payment program she uses.
   - The expected value, $\mathit{faceValue} \times (\mathit{winProb} + 1) / 2^{64}$, is at least the price of the service the ticket pays for.
   - $\mathit{faceValue}$ is large enough to be worth the cost of redemption.
   - $\mathit{decayStart}$ and $\mathit{expiry}$ leave her enough time to redeem.
2. **Checks the signature.** $\mathit{creatorSig}$ is a valid signature of $\mathit{ticketHash}$ under $\mathit{creator}$.
3. **Checks the deposit.** Using her view of Solana, the creator's ticket fund holds at least $\mathit{faceValue}$, preferably a comfortable multiple of it, the penalty escrow meets her minimum, the deposit has no outstanding claims, and no withdrawal is pending that would unlock before she could redeem.
4. **Checks for a win.** She interprets the first eight bytes of $h(\mathit{ticketHash} \parallel \mathit{rand})$ as an unsigned big-endian integer. The ticket wins if that integer is at most $\mathit{winProb}$.

A valid ticket has value to Alice whether or not it wins. A winning ticket is redeemed.

### D.6 Redeeming a Ticket

Alice submits a Solana transaction that she signs with the $\mathit{recipient}$ key. It contains two instructions:

1. An instruction to the built-in Ed25519 program, asking it to verify $\mathit{creatorSig}$ over $\mathit{ticketHash}$ under $\mathit{creator}$. If the signature is invalid, the whole transaction fails.
2. An instruction to the payment program carrying $\mathit{rand}$, $\mathit{nonce}$, $\mathit{faceValue}$, $\mathit{winProb}$, $\mathit{decayStart}$, $\mathit{expiry}$, and $\mathit{creator}$, together with the accounts involved: the deposit record, the ticket fund, the penalty escrow, the receipt, and Alice's token account.

The payment program then executes as follows.

1. **Compute** $\mathit{randHash} = h(\mathit{rand})$ and $\mathit{ticketHash}$ from the supplied fields, the program's own address, and the $\mathit{recipient}$ key that signed the transaction.
2. **Verify**, failing the transaction if any check does not hold:
   - The preceding instruction in this transaction is an Ed25519 verification whose public key is $\mathit{creator}$ and whose message is the computed $\mathit{ticketHash}$.
   - The current slot is not past $\mathit{expiry}$.
   - No receipt exists for $\mathit{ticketHash}$.
   - The ticket is a winner by the rule in [D.5](#d5-ticket-verification).
3. **Record** the redemption by creating the receipt account, which notes the token account Alice has named to be paid. Alice pays its storage deposit.
4. **Compute the payout.** It is $\mathit{faceValue}$ if the current slot is at or before $\mathit{decayStart}$, and is halved for each fixed interval of slots that has passed since.
5. **Settle.**
   - If the ticket fund holds at least the payout, transfer the payout to Alice.
   - Otherwise, transfer whatever the ticket fund holds to Alice, burn whatever the penalty escrow holds, and record the unpaid remainder as a claim: in the receipt, as the amount still owed, and in the deposit record, added to the total of outstanding claims.

After $\mathit{expiry}$, and once nothing is owed on it, Alice may close the receipt account and recover its storage deposit.

Because the recipient is identified by the transaction signature, a ticket cannot be redeemed by anyone but the party it names, and no second ticket signature is needed. Because the recomputed hash includes the program's address, a ticket cannot be replayed against another deployment.

A failed Solana transaction still pays its fee. Every check the program performs can be performed in advance by Alice, and she should simulate a redemption before submitting it.

Slashing the penalty escrow makes double spending unprofitable: a sender who issues more winning tickets than the ticket fund can cover loses more than is gained. It does not by itself stop a sender from overspending on a large scale across many sellers at once. The decay of ticket value addresses that. Because sellers are pushed to redeem winning tickets promptly, the balance of a creator's ticket fund is a current picture of its obligations, and any seller can see how quickly it is being drawn down and decline further tickets from a creator whose funds are running low. An honest customer who pays several sellers from one deposit can be slashed by bad luck if several tickets win at once, and should keep the ticket fund at a multiple of the largest face value in use. [D.7](#d7-owner-key-and-claims) describes what happens to the tickets left unpaid.

### D.7 Owner Key and Claims

**Two keys.** The creator key of [D.3](#d3-ticket-definitions) is the deposit's ticket key. It has to be available wherever tickets are signed, which on a phone means inside a background process that runs while the device is locked. The owner key is used only to open the deposit, to withdraw from it, and to close it, and can be kept behind whatever protection the customer's device offers. A client derives a separate owner key for each deposit, so that owner keys do not link deposits to one another ([Section 7.10](#710-anonymity)).

Opening a deposit requires both signatures. The deposit record's address is derived from the creator key alone, and without the creator's signature anyone could open the deposit for someone else's creator key first and name themselves its owner.

The separation has a limit that should be understood. Whoever holds the ticket key can sign tickets, and a ticket made out to an account of the thief's own, with a face value equal to the whole ticket fund and a threshold that always wins, is a valid ticket. A stolen ticket key therefore exposes the ticket fund. It does not expose the penalty escrow, which a thief can cause to be burned but cannot take, and it does not allow any withdrawal. A customer limits the exposure by keeping the ticket fund of any one deposit small.

**Claims.** When a winning ticket is redeemed against a ticket fund that cannot cover it, the seller is paid what the fund holds, the escrow is burned, and the remainder becomes a claim. The amount of a claim is fixed when it is created. It does not decay further and does not expire.

A ticket redeemed after a slash, when the escrow is already empty, is treated the same way: it is paid from the fund as far as the fund allows, and the rest becomes a claim. There is nothing left to burn.

A claim is paid by a **settle** instruction, which moves tokens from the ticket fund to the token account recorded in the receipt, up to the amount owed, and reduces the receipt's amount and the deposit's total accordingly. Anyone may submit it. The seller will, when it sees tokens arrive in the fund. The customer can also settle its own debts without the seller's cooperation, which matters because of the next rule. Claims are paid in the order in which settlement is requested.

While a deposit has any outstanding claim, no withdrawal from it can be completed and it cannot be closed. A seller checking a deposit ([D.5](#d5-ticket-verification)) declines tickets drawn on one with claims outstanding. A customer who wants the deposit back, or wants to go on using it, must first pay what it owes.

**What this does and does not achieve.** An honest customer slashed by bad luck loses its escrow, as before, but the sellers it owes are paid as soon as it refills the fund, and it can then continue. A customer that overspent on purpose has no reason to refill, and its claims will go unpaid, but whatever remains in that deposit is locked for good.

Paying claims out of the escrow instead of burning it would pay sellers sooner, and it is deliberately not done. Nothing distinguishes a seller's winning ticket from one the customer has issued to itself. If the escrow could be paid out against tickets, a customer that had overspent would issue itself a winning ticket for the amount of the escrow and take it back, and the penalty would cost nothing. The escrow deters overspending only because no one can receive it.

## Appendix E: Additional Payment Details

### E.1 How Much Will Packets Cost?

Assume an average packet of one kilobyte. For an upper bound on its price, take a high cloud data-transfer price of 14 cents per gigabyte. That gives $1.4 \times 10^{-7}$ dollars per packet, or about one seventy-thousandth of a cent.

Bandwidth is a wasting good. For most sellers, capacity that goes unsold is lost. The market price is therefore likely to be well below this bound.

### E.2 Building Micropayments from Macropayments

The basic difficulty of blockchain micropayments is the transaction fee. Paying for each kilobyte with its own Solana transaction would cost thousands of times the value transferred.

One approach, used by Mojo Nation in the early 2000s, is to keep a running balance between each pair of nodes and settle when it drifts too far from zero. Two problems arise. Each settlement still costs a transaction, so the balance has to grow to many megabytes' worth of bandwidth before settling is worthwhile. And a peer approaching the settlement threshold knows it, and is tempted to disconnect and return under a new identity instead of paying. For the same reason, a seller cannot simply extend credit or free samples to unknown peers: an attacker would consume the allowance, discard the identity, and repeat. This is why Market operations are paid for like any other traffic ([Section 5.2](#52-fundamental-peddler-operations)).

### E.3 Payment Channels

Payment channels [27] are the best-known second-layer technique. The sender locks tokens in an on-chain account from which they can go only to the recipient or, after a timeout, back to the sender. The sender then signs a series of off-chain messages, each authorizing a larger cumulative payment. The recipient submits the last one before the timeout. Any number of payments cost two on-chain transactions: one to open the channel and one to close it.

Channels are efficient for a long relationship between two parties. They are less suitable when many senders deal briefly with many recipients who change often, which is exactly the situation of a customer building chains from randomly selected sellers. Every new pairing needs a new channel, with its own setup transaction and its own locked funds, before any service can be bought. On Solana the fee for opening a channel is small, but the storage deposits, the locked capital, and the public on-chain record linking the customer to each seller in advance all remain.

### E.4 Probabilistic Payments

The minimum on-chain cost of settling any set of micropayments is one transaction. Probabilistic payments approach that minimum by removing the setup transaction.

Mining pools offer a helpful comparison. A pool cannot wait for each member to find a block before paying, so members submit solutions to the same problem at reduced difficulty. These prove how much work a member is doing whether or not any of them solves a block. Probabilistic tickets apply the same idea to payment: the sender continually proves to the recipient that it is being paid on average, whether or not any particular ticket pays out. No per-recipient setup is required, and only the recipient pays a fee, and only when redeeming a winner.

Compared with a payment channel, the cost is exactness. A recipient receives the right amount in expectation and not to the unit. By choosing face value, win probability, and ticket frequency, the variance can be made small enough that for a seller providing any sustained amount of service the difference is negligible. As [Section 7.6](#76-transaction-costs-on-solana) notes, Solana's low redemption cost permits low face values, which reduces the variance further. The benefit is that one deposit can pay for arbitrarily small amounts of service from an arbitrary number of sellers, each of whom can verify the exact terms of what it is receiving.

### E.5 Program Design and Performance

The dominant costs of redemption are the two signature verifications, which are reflected in the transaction fee, and the token transfer. Several refinements are available:

- **Compact tickets.** Fields are packed tightly to reduce transaction size.
- **Batched redemption.** Several winning tickets can be redeemed in one transaction, limited by Solana's transaction size, sharing the fee for the seller's signature.
- **Receipt management.** Receipts are closed after expiry to recover their storage deposits. If receipts prove too costly in locked capital, alternatives exist, such as a compact per-deposit record of redeemed tickets within a sliding window of slots.
- **Tunable settlement rate.** A long-running seller that is content to be paid on average every few days can accept higher face values and lower win probabilities, reducing its fee overhead further.

Stronger anonymity will raise costs. Verifying a zero-knowledge proof on-chain uses far more computation than verifying a signature, although Solana's support for pairing operations keeps it within a transaction's compute limit. Users who want the stronger guarantee may find the cost worthwhile, and the tunable settlement rate lets them spread it over more service.

### E.6 Further Token Details

**Incentivization.** A new decentralized network faces a chicken-and-egg problem. The more relays and proxies there are, the more useful the network is to customers. The more customers there are, the more worthwhile it is to run a relay or proxy. A network token gives early participants on both sides a share in the network's success and so helps it get started.

**Decoupling.** A dedicated token separates the market value of this network from that of the platform beneath it. The price of SOL reflects general sentiment about cryptocurrencies and the fortunes of every project on Solana. The success or failure of one project barely moves it. A token specific to the network is a far better indicator of the network's size and health.

**A liquid market.** A liquid market in a network-specific token lets those who depend on the network hedge against its failure. That is the original purpose of financial derivatives. Decentralized exchanges on Solana make such markets accessible without a trusted intermediary.

**Aligned incentives.** A token that derives its value only from this network is a strong incentive for anyone working toward the network's success. On-chain programs can lock tokens to a release schedule, which keeps holders focused on the long-term health of the system and not on any particular team or company. If the network used SOL and contributors held locked SOL, their incentive would be the success of Solana in general.

### E.7 Verifiable Random Functions

The ticket scheme can be made less interactive by replacing the recipient's random-number commitment with a verifiable random function (VRF). A VRF, introduced by Micali, Rabin, and Vadhan [28] and standardized in RFC 9381 [29], lets the holder of a secret key compute, for any input, an output that looks random together with a proof that it is the unique correct output for that key and input.

With a VRF, a sender needs only the recipient's VRF public key to construct tickets. The recipient publishes this key along with its other service information ([Section 5.2](#52-fundamental-peddler-operations)). The sender places the key in the ticket where the commitment would be. The recipient evaluates the VRF on the ticket hash, and the output is compared with the win threshold. No per-ticket message from recipient to sender is required. To respect key separation, the VRF key should be distinct from the recipient's payment key.

An ordinary Ed25519 signature cannot stand in for the VRF. A VRF output must be unique, and Ed25519 signatures are not: a signer can produce many valid signatures of the same message, and a recipient could search among them for one that wins.

RFC 9381 defines a VRF over the same curve Ed25519 uses. Verifying it on-chain requires elliptic-curve group operations inside the payment program. Solana has system calls for such operations, but whether verification fits acceptably within a redemption's compute budget, and whether the required system calls can be relied upon on the main network, has to be established by experiment. The commitment-based scheme of [Appendix D](#appendix-d-payment-protocol-and-definitions) is the baseline design until then.

## Appendix F: Related Work

This design draws on work in peer-to-peer networking, cryptography, overlay networks, and blockchains.

### F.1 Virtual Private Networks

VPNs encrypt a subscriber's traffic across an untrusted network. This can prevent tracking of browsing habits and of identifiers such as the subscriber's IP address, and can get around access restrictions.

A VPN connection should not be assumed to be private. Some providers log their customers' activity and sell it. The addresses of a provider's servers are identifiable, which lets governments and commercial services block them. These weaknesses motivated decentralized overlay networks, which provide a similar service through a constantly changing set of exit nodes.

### F.2 Peer-to-Peer Protocols

**Napster and Gnutella.** Napster popularized peer-to-peer file sharing but relied on a central directory of files and peers. That central point made it vulnerable to legal action by the recording industry, which shut it down. Gnutella responded by distributing the index across the peers themselves. That gain in resilience inspired more structured ways of distributing an index, most notably distributed hash tables such as Chord [5] and Kademlia [18].

**Onion routing and Tor.** Onion routing was developed in the mid-1990s at the U.S. Naval Research Laboratory. A message is encrypted in layers by its sender and decrypted one layer at a time by each node it passes through. An intermediate node learns only where to send the message next. Tor [8] is the most widely used implementation, with several thousand volunteer-run relays and a few million users.

Tor's reliance on a central directory of nodes and on volunteers limits its capacity. It has no mechanism to pay for bandwidth, and retrofitting one is difficult because payment and routing are not coupled in its design. Tor also offers no way for an exit operator to limit the destinations it serves beyond port-level policies, which discourages people from running exits. Finally, Tor's support for hidden services has tied its public image to the illegal markets that used them. This design, in contrast, pays for bandwidth, lets proxies publish whitelists, and focuses on open access to the public Internet.

**Garlic routing and I2P.** The Invisible Internet Project (I2P) is an anonymizing network based on principles similar to Tor's but designed mainly as a self-contained network. Its garlic routing bundles several messages together, each encrypted in layers, which makes traffic analysis harder. I2P has no central directory. Its network database is maintained by a subset of peers called floodfill routers, and that mechanism has been shown to be open to manipulation by a modest number of malicious nodes [16].

### F.3 Blockchain Platforms

Blockchains provide permissionless, decentralized agreement on shared state and use tokens to reward those who maintain it.

**Bitcoin and Ethereum.** Bitcoin [19] introduced decentralized digital cash secured by proof-of-work. Ethereum generalized the idea with smart contracts, programs whose execution every node can verify, and established the practice of application-specific tokens. The design from which this one descends [1] was specified for Ethereum.

**Solana.** Solana [6] is a proof-of-stake blockchain designed for high throughput and low fees. Its account model, token program, and native Ed25519 signatures shape the payment scheme in this paper as described in [Section 2](#2-why-solana).

**Orchid.** The Orchid whitepaper [1] is the direct ancestor of this document. The network that Orchid Labs later deployed on Ethereum differs from that whitepaper in important respects, notably in selecting providers by stake instead of by proof-of-work Medallions. This design keeps the whitepaper's proof-of-work Market for the reasons given in [Section 6.2](#62-selection-of-proof-type).

## Appendix G: Wire Protocol

This appendix specifies version 1 of the protocol that nodes speak to one another: how two nodes connect, how a customer establishes a key with each seller in a chain, how the operations of [Section 5.2](#52-fundamental-peddler-operations) and [Section 8.1](#81-specification-for-the-sale-of-bandwidth) are encoded, and how a proxy matches a host name against its whitelist. Like the parameters elsewhere in this paper, the constants here are provisional. The structure is meant to be stable enough to implement against.

### G.1 Conventions

- **Integers** are unsigned and little-endian, which is the convention of Solana programs. This applies to the integer fields hashed into $\mathit{ticketHash}$ ([Appendix D.3](#d3-ticket-definitions)) and to the cycle number in a Medallion. The one exception is the win test of [Appendix D.5](#d5-ticket-verification), which reads eight bytes of a hash as a big-endian integer, as stated there.
- **Structures** are the concatenation of their fields in the order listed, with no padding and no self-description. A variable-length field is preceded by its length as a `u16`. A list is preceded by its count, of the width stated.
- **Primitives.** $h$ is SHA-256 and signatures are Ed25519, as everywhere in this paper. Key agreement is X25519 [39]. Authenticated encryption is NaCl's `secretbox` [30] (XSalsa20 with a Poly1305 authenticator, adding 16 bytes). The layers of a relay cell use a wide-block cipher, described in [G.5](#g5-relay-cells).
- **Key conversion.** A node's X25519 key is derived from its Ed25519 key by the standard map between the two forms of the curve, so a seller needs no separate key for key agreement and the binding between the two is automatic. Using one key for both purposes is acceptable here because every signature and every hash in the protocol is domain-separated.
- **Tags.** Every signature and every hash with a distinct purpose begins with a tag, an ASCII string of the form `FSP1/purpose`. FSP is a placeholder, like the name of the protocol. The tags are `ticket`, `medallion`, `table`, `continuity`, `services`, `contact`, `description`, `handshake`, `key`, `confirm`, `chain`, `ice-ufrag`, `ice-pwd`, and `ice-client`.
- **Version.** The protocol version is one byte, currently 1. It is sent when a session is opened. A node that does not support the version it is offered refuses the session.

### G.2 Links

A **link** is a WebRTC peer connection between two nodes that carries a single data channel: reliable, ordered, binary, and pre-negotiated with stream identifier 0 [38]. WebRTC encrypts the link with DTLS. Each node presents a self-signed certificate, which the other end checks against a fingerprint it obtained beforehand by one of the means below.

WebRTC needs each end to learn the other's certificate fingerprint, connectivity-check credentials, and candidate addresses before a connection can form [37]. Nodes exchange this as a compact **link description** and build whatever session description their WebRTC library expects from it locally.

| Field | Type | Meaning |
|---|---|---|
| fingerprint | 32 bytes | SHA-256 of the DTLS certificate |
| ufrag | length, bytes | ICE user name fragment |
| pwd | length, bytes | ICE password |
| candidates | `u8` count, then entries | Each entry is a type (`u8`: 0 host, 1 server-reflexive), an address (16 bytes, IPv4 in mapped form), and a UDP port (`u16`) |

All candidates are gathered before a description is sent. There is no incremental exchange.

Between Peddlers, and between a customer's sellers, a description travels as a **signed description**: the description, the signer's Medallion public key, the Medallion public key of the intended peer, an expiry slot, and the signer's signature over the hash of the preceding fields. A description offered to one peer cannot be replayed to another or used after it expires.

There are two ways for a description to reach the other end.

**Direct connection.** A Peddler that can accept unsolicited connections publishes a **contact record**:

| Field | Type | Meaning |
|---|---|---|
| version | `u8` | 1 |
| continuity key | 32 bytes | The Peddler's continuity key ([Section 5.9](#59-regeneration-and-handover)) |
| address | 16 bytes | Public IP address |
| port | `u16` | UDP port |
| fingerprint | 32 bytes | SHA-256 of the standing DTLS certificate used on this port |
| knock | 16 bytes | Random value from which connectivity-check credentials are derived |
| issued | `u64` | Slot at which the record was made |
| signature | 64 bytes | By the continuity key, over the hash of the preceding fields |

A contact record contains everything a link description would, so a node that holds one can connect with no exchange at all, in the manner of libp2p's WebRTC Direct transport [41]. The credentials are computed by both ends from the knock value. Writing $\mathrm{hex}_n$ for the first $n$ hexadecimal characters of a digest:

```text
Peddler ufrag = hex_16(h("FSP1/ice-ufrag" || knock))
Peddler pwd   = hex_32(h("FSP1/ice-pwd"   || knock))
client  ufrag = u, 16 random hexadecimal characters chosen by the client
client  pwd   = hex_32(h("FSP1/ice-client" || knock || u))
```

The Peddler's port answers a connectivity check only if its integrity code verifies under these credentials, and is silent to everything else. Someone who probes the port without the record learns nothing from it. Someone who holds the record already knows the address.

A Peddler with a contact record is **directly reachable**. It includes the record in its service descriptor ([G.9](#g9-structures)). Contact records are what the bootstrapping channels of [Section 5.6](#56-finding-entry-nodes) distribute, and what a customer stores in order to return to its guard. A Peddler whose address or certificate changes sends a new record over its open service connections.

The client end of a direct connection is not authenticated. A customer is anonymous to its first hop apart from its IP address.

**Carried description.** Two nodes with no link between them can form one if some party has a route ([G.3](#g3-cells-and-routes)) to each. That party asks the first node for a signed description, delivers it to the second, and returns the second's signed description to the first. A customer does this for adjacent sellers in its chain ([G.6](#g6-building-a-chain)). A node that has a route to a Peddler can do it on its own behalf, sending its own description over the route. That is how a joining Peddler forms links to its forced connections, having navigated to each from its entry Peddler.

**Address discovery.** A node behind a network address translator learns its public address by sending connectivity checks to directly reachable Peddlers whose contact records it holds, and lists the result as a server-reflexive candidate. There is no relay of last resort. If two nodes cannot form a link, the party that wanted them joined selects a different node.

### G.3 Cells and Routes

Everything sent on a link is a **cell** of exactly 1,024 bytes. The size is chosen so that a cell and its transport overhead fit in one datagram on common paths. Every cell is the same size on every link, so that the size of what a node handles says nothing about its place in a chain or about what it is carrying.

| Field | Type | Meaning |
|---|---|---|
| route | `u32` | Identifies a route on this link |
| kind | `u8` | See below |
| body | 1,019 bytes | Depends on kind |

A **route** is a path from a customer through one or more sellers. On each link it crosses it has a route number, chosen by the node that extends the route onto that link. The node that opened the link chooses odd numbers and the other node even ones. Route 0 is reserved. A seller keeps, for each route, the link and number on the customer's side and at most one link and number on the far side.

| Kind | Name | Body |
|---|---|---|
| 0 | PAD | Ignored. Fills a link that is being held at a fixed rate. |
| 1 | OPEN | Begins a session on a new route ([G.4](#g4-sessions)) |
| 2 | OPENED | Completes it |
| 3 | RELAY | 1,019 bytes of layered ciphertext ([G.5](#g5-relay-cells)) |
| 4 | RATCHET | A length and an encrypted ticket, passed one link toward the customer ([G.7](#g7-payment-messages)) |
| 5 | CLOSE | A reason code. Ends the route in both directions. |
| 6 | CONTROL | Route 0 only, between Peddlers ([G.10](#g10-link-control-between-peddlers)) |

Where the contents of an OPEN, OPENED, RATCHET, or CLOSE cell are shorter than the body, the rest of the body is zeros. A node that receives such a cell with anything else there treats it as malformed. Each of these cells therefore has exactly one encoding, and the unused space cannot be used to carry a signal.

The two kinds of connection in [Section 5.9](#59-regeneration-and-handover) correspond to two uses of links. A Market link joins two Peddlers that are forced connections and carries many routes at once, those of customers and joining Peddlers navigating the Market. A service link is opened for one customer's chain and carries only that customer's routes.

### G.4 Sessions

A **session** is the keyed relationship between a customer and one seller on one route. It is what [Section 8.1](#81-specification-for-the-sale-of-bandwidth) calls a connection with its own encryption key. A customer has one session with each seller on a route, and establishes them one at a time, each through the sellers before it.

The handshake authenticates the seller to the customer and tells the seller nothing about the customer. It follows the one-way authenticated design used by Tor [36]. Let $B$ be the seller's X25519 public key, derived from either its Medallion key (key type 1) or its continuity key (key type 2). The customer uses the Medallion key for a seller it has found through the Market, because that is the key the signed routing tables vouch for. It uses the continuity key for a seller it is contacting from a contact record.

```text
Customer:  generate ephemeral X25519 pair (x, X)
           send     version, key type, X

Seller:    generate ephemeral X25519 pair (y, Y)
           secret  = h("FSP1/handshake" || DH(y, X) || DH(b, X) || B || X || Y)
           confirm = h("FSP1/confirm" || secret)
           send     Y, confirm
           erase    y

Customer:  secret  = h("FSP1/handshake" || DH(x, Y) || DH(x, B) || B || X || Y)
           check    confirm
           erase    x
```

Either side abandons the handshake if a Diffie-Hellman result is all zeros. Five keys are derived from the secret, $K_i = h(\text{“FSP1/key”} \parallel \mathit{secret} \parallel i)$ with $i$ a single byte:

| $i$ | Key | Use |
|---|---|---|
| 1 | forward transit | Layer removed by this seller from every cell going away from the customer |
| 2 | forward end | Seals cells addressed to this seller |
| 3 | backward transit | Layer added by this seller to every cell going toward the customer |
| 4 | backward end | Seals cells originated by this seller |
| 5 | ratchet | Seals tickets delivered to this seller through its successor |

To open a session with the first seller on a route, the customer sends the handshake in an OPEN cell and receives the reply in an OPENED cell. To open a session with a later seller, the customer sends the handshake inside an EXTEND command to the seller before it ([G.6](#g6-building-a-chain)), which forwards it in an OPEN cell on the next link and returns the reply.

A session's keys depend on nothing but the handshake. They are unaffected when the seller's position expires, which is what allows a chain to continue through a regeneration ([Section 5.9](#59-regeneration-and-handover)). Because the ephemeral keys are erased, a later compromise of the seller's long-term key does not expose a past session.

### G.5 Relay Cells

The body of a RELAY cell is encrypted in layers, one per seller between the customer and the seller the cell is for. Every layer preserves length, so the body is 1,019 bytes on every link.

Before encryption, the innermost content is a **payload** of 1,003 bytes:

| Field | Type | Meaning |
|---|---|---|
| command | `u8` | See [G.6](#g6-building-a-chain) to [G.8](#g8-streams) |
| flags | `u8` | Bit 0: more fragments of this message follow |
| stream | `u16` | Stream number, or 0 |
| length | `u16` | Bytes of data in use, at most 997 |
| data | 997 bytes | Command data, then zeros |

A message too large for one payload is sent as consecutive payloads with the same command and the fragment flag set on all but the last.

Each transit layer is one application of a tweakable wide-block cipher $W$: a keyed permutation of the whole 1,019-byte body, under which a change to any bit of the input changes the entire output in a way that cannot be predicted or steered without the key. The provisional choice is HCTR2 [42] with AES-256. NaCl offers no cipher of this kind, so this is the one primitive in the protocol that comes from outside it.

Each seller keeps, for each route and each direction, a counter of RELAY cells and a 32-byte **chain value**. The chain value begins as $h(\text{“FSP1/chain”} \parallel K)$, where $K$ is the seller's transit key for that direction. After each cell it is replaced by

$$h(\text{“FSP1/chain”} \parallel \text{chain value} \parallel \text{first 32 bytes of the body with this seller's layer absent})$$

that is, the body after the seller has removed its layer from a cell going away from the customer, or before it has added its layer to a cell going toward the customer. The chain value is the tweak for the seller's transit layer on the next cell. The counter, as a `u64` followed by sixteen zero bytes, is the `secretbox` nonce for the seller's end keys. Links deliver cells reliably and in order, and the customer computes every intermediate form of every cell it builds or unwraps, so it can track every seller's counters and chain values.

**Away from the customer.** To send a payload to the $k$-th seller on a route, the customer seals it with `secretbox` under that seller's forward end key, giving 1,019 bytes, and then encrypts with $W$ under the forward transit keys of sellers $k, k-1, \ldots, 1$ in turn. A seller receiving a RELAY cell decrypts its transit layer, then tries to open the result with its forward end key. If that succeeds, the cell is addressed to it and it acts on the payload. If it fails, the seller forwards the body, as it now stands, on the far side of the route. If there is no far side, the seller closes the route.

**Toward the customer.** A seller originating a payload seals it under its backward end key and encrypts it with $W$ under its backward transit key. Each seller nearer the customer encrypts with its own backward transit key as the cell passes. The customer removes the transit layers in order from the first seller outward, trying the corresponding backward end key after each, and so learns which seller the payload came from.

A seller between the customer and the addressee sees only ciphertext that changes at every hop, and cannot tell a cell that carries data from one that carries a command or padding.

**Why the layers are wide-block and chained.** If transit layers were an ordinary stream cipher, a seller could mark a cell by flipping bits in it. The mark would pass through honest sellers unchanged, and a colluding seller further along could remove it, see the cell authenticate, and so confirm that the two are on the same route, with the route still working and the customer unaware. This is the tagging attack on Tor's original relay encryption, and Tor has proposed replacing that encryption for the same reason.

With $W$, any change to a cell is turned into noise across the whole body by the next honest seller's layer, and no later seller can undo it. With chaining, the damage is permanent: the altered cell leaves every later seller's chain value different from the one the customer is tracking, so no further cell on the route in that direction will authenticate. Replayed, dropped, and reordered cells have the same effect. A seller cannot mark a cell and leave the route working.

**What remains.** A seller can still destroy a route, and a colluding seller further along sees it happen: a cell arrives that authenticates for no one, which never occurs by accident on a reliable link. Two colluding sellers separated by honest ones can therefore confirm that they share a route, once, at the price of that route. No encryption of the cell can prevent this, because any seller can always stop forwarding. Bandwidth burning does not hide it. [Appendix B.1](#b1-collusion-attacks-on-chains) accounts for it.

The defense is that the act is visible to the customer and costly to repeat. The customer sends PROBE commands ([G.6](#g6-building-a-chain)) to each seller on a route at unpredictable times. When the sellers beyond some point stop answering while those before it still answer, the route has been broken at that point. The reference client then abandons the route, replaces the seller on each side of the break, and does not reuse either in a chain with the other. If one side of the break is the guard, the client keeps a count, and replaces a guard whose routes break more often than the failure rate of its other sellers would explain. An attacker who uses this attack confirms one route and loses the positions that made the confirmation possible.

### G.6 Building a Chain

The commands below are carried in payloads. Codes below `0x80` travel away from the customer and codes from `0x80` toward it, except where noted.

| Code | Command | Data | Operation in Sections 5.2 and 8.1 |
|---|---|---|---|
| `0x00` | DUMMY | none; either direction | Dummy Data |
| `0x01` | SERVICES_GET | none | List Services |
| `0x81` | SERVICES | service descriptor | |
| `0x02` | TABLE_GET | none | Get Routing Table and Medallion |
| `0x82` | TABLE | founding Medallion, current Medallion, signed routing table, relay price | |
| `0x03` | MEDALLION_GET | none | [Section 5.9](#59-regeneration-and-handover) |
| `0x83` | MEDALLION | founding Medallion, current Medallion, continuity statement | |
| `0x04` | EXTEND | version, key type, target, $X$ | Relay Traffic; last step of Initiate Connection |
| `0x84` | EXTENDED | $Y$, confirm | |
| `0x05` | OFFER_GET | link handle (`u16`), peer's Medallion key | Initiate Connection |
| `0x85` | OFFER | link handle, signed description | |
| `0x06` | ACCEPT | purpose (`u8`), signed description | Initiate Connection, at the far end |
| `0x86` | ANSWER | signed description | |
| `0x07` | ANSWER_PUT | link handle, signed description | Initiate Connection |
| `0x87` | LINKED | link handle, status | |
| `0x08` | BURN | rate in cells per second (`u32`), profile (`u8`) | Burn at Rate |
| `0x0B` | PROBE | 8 random bytes | [G.5](#g5-relay-cells) |
| `0x8B` | PROBED | the same 8 bytes | |
| `0xFF` | ERROR | command, code; toward the customer | |

The target of EXTEND is either a Peddler address, meaning the Market link to that member of the seller's routing table, or a link handle, meaning a service link the customer has had the seller open. MEDALLION is also sent unprompted when a seller's position is about to expire, carrying the Medallions and continuity statement of its next position.

A seller answers PROBE at once and does nothing else with it. A seller answers SERVICES_GET and MEDALLION_GET, and sends its first ticket commitments ([G.7](#g7-payment-messages)), before it has been paid anything. Every other command requires the route to be in credit.

**Navigation.** To reach the Peddler nearest a target address, a customer sends TABLE_GET to the last seller on a route, verifies the Medallions and the signatures on the routing table, picks the listed Peddler nearest the target, and sends EXTEND naming that Peddler's address and keyed to its Medallion key as given in the table. It repeats this until the table shows that no listed Peddler is nearer. A navigation route crosses Market links only.

**Chains.** A chain is a route that crosses service links. Suppose a customer with guard $G$ wants the chain $G$, $R$, $P$.

1. The customer connects to $G$ from its contact record, opens a session keyed to $G$'s continuity key, and checks $G$'s Medallions and continuity statement with MEDALLION_GET.
2. From $G$, the customer navigates to a random address and arrives at $R$. It checks $R$'s services. It does the same on a second navigation route to find $P$. Both routes begin at $G$, so no other Peddler sees the customer's IP address.
3. The customer sends OFFER_GET to $G$, naming $R$. $G$ returns a signed description for a new link. The customer delivers it to $R$ in an ACCEPT command over the navigation route, and $R$ returns its own signed description. The customer hands that to $G$ with ANSWER_PUT. $G$ and $R$ form the link and $G$ reports LINKED.
4. The customer sends EXTEND to $G$ on the chain route, naming the new link and keyed to $R$'s Medallion key. It now has a session with $R$ over a link that carries nothing else.
5. The customer repeats steps 3 and 4 with $R$ in place of $G$ and $P$ in place of $R$.
6. The customer closes the navigation routes and opens streams at $P$ ([G.8](#g8-streams)).

A joining Peddler forms its Market links the same way, with itself as one end: it navigates to each forced connection and sends its own description in ACCEPT with the purpose set to Market.

**Burning.** On receiving BURN, a seller sends RELAY cells toward the customer on that route at exactly the stated rate, queueing real cells and originating DUMMY cells to fill. The customer holds the other direction at a fixed rate itself by sending DUMMY cells addressed to the same seller. Profile 0 is a constant rate. Other profiles, for the variable rates of [Section 8.2](#82-guard-nodes-and-bandwidth-burning), are not yet defined.

**Queues.** A seller keeps a bounded queue per route and direction. When one fills, it stops reading the link that feeds it, and the reliable transport pushes the delay back toward the sender.

### G.7 Payment Messages

A ticket on the wire is the fields of [Appendix D.3](#d3-ticket-definitions) in this order: $\mathit{program}$, $\mathit{creator}$, $\mathit{recipient}$, $\mathit{randHash}$, $\mathit{nonce}$, $\mathit{faceValue}$, $\mathit{winProb}$, $\mathit{decayStart}$, $\mathit{expiry}$, $\mathit{creatorSig}$. That is exactly 256 bytes. The ticket hash is not sent, since the recipient recomputes it.

| Code | Command | Data |
|---|---|---|
| `0x89` | COMMIT | count (`u8`, at most 31), then that many 32-byte commitments; toward the customer |
| `0x09` | TICKET | one ticket |
| `0x0A` | RATCHET_PUT | length, sealed ticket |

A seller sends COMMIT as soon as a session opens and again whenever the customer's supply runs low. Each commitment backs one ticket.

A customer can pay a seller in two ways. TICKET delivers a ticket to the seller it is addressed to. RATCHET_PUT is the Ratchet Ticket of [Section 8.1](#81-specification-for-the-sale-of-bandwidth): it is addressed to the seller *after* the one being paid. That seller takes the sealed ticket from the command and sends it back one link in a RATCHET cell, and the seller before it opens the ticket with its ratchet key. The ticket is sealed with `secretbox` under the ratchet key of the seller being paid, using a counter of its own as the nonce, so the seller that passes it along cannot read it.

The point of the ratchet is that a seller paid this way is paid only if the cells it forwards are arriving at the next seller. The last seller in a chain has no successor and is paid with TICKET. A customer also uses TICKET to pay in advance when a session opens, and on navigation routes.

A seller charges for every RELAY cell it forwards or consumes on a route, in either direction, including dummy cells. Prices are quoted per gibibyte, and a cell is counted as 1,024 bytes. PAD, RATCHET, and CLOSE cells are not charged.

### G.8 Streams

A proxy carries each connection to a website as a **stream** on the customer's route. Streams are numbered by the customer.

| Code | Command | Data | Operation |
|---|---|---|---|
| `0x10` | BEGIN | port (`u16`), host name | Initial Web Connection |
| `0x90` | CONNECTED | none | |
| `0x11` | DATA | up to 997 bytes; either direction | |
| `0x12` | END | reason (`u8`); either direction | |
| `0x13` | WINDOW | credit in cells (`u16`); either direction | |

On BEGIN, the proxy checks the name and port against its policy ([G.9](#g9-structures)), resolves the name, refuses any result that is not a public address, and opens a TCP connection. It answers CONNECTED, or END with a reason: refused by policy, name not found, address not public, connection failed. The customer's TLS session then runs end to end inside DATA commands. The proxy forwards bytes and holds no keys for them.

Each end of a stream may send 1,024 DATA cells before it must wait for credit. The receiver grants more with WINDOW as it passes data onward. This keeps one stalled stream from holding up others on the same route.

### G.9 Structures

**Medallion.** The fields of [Appendix C](#appendix-c-medallion-engineering-specification) in order: cycle (`u64`), block hash (32 bytes), public key (32 bytes), signature (64 bytes), and the Equihash solution as a length and bytes in the compact encoding for the network's parameters. This is the canonical encoding whose hash is a Peddler's address.

**Signed routing table.**

| Field | Type |
|---|---|
| owner's Medallion key | 32 bytes |
| owner's founding cycle | `u64` |
| cycle of issue | `u64` |
| entries | `u8` count, then for each: address (32 bytes) and Medallion key (32 bytes) |
| owner's signature | 64 bytes |
| entry signatures | one of 64 bytes per entry, in the same order |

Every signature is over the hash of the fields before the first signature. Entries are in order of distance from the owner.

**Service descriptor.** The answer to List Services, signed by the seller's Medallion key.

| Field | Type | Meaning |
|---|---|---|
| version | `u8` | 1 |
| roles | `u8` | Bit 0 relay, bit 1 proxy, bit 2 directly reachable, bit 3 open proxy |
| continuity key | 32 bytes | |
| recipient | 32 bytes | The Solana account that tickets must name |
| programs | `u8` count, then 32 bytes each | Payment programs accepted |
| mint | 32 bytes | Token accepted |
| relay price | `u64` | Base units per gibibyte |
| proxy price | `u64` | Base units per gibibyte |
| face value range | two `u64` | Smallest and largest acceptable |
| minimum win threshold | `u64` | Smallest acceptable $\mathit{winProb}$ |
| minimum validity | two `u64` | Slots required before decay start, and before expiry |
| minimum escrow | `u64` | Penalty escrow the customer's deposit must hold |
| credit limit | `u32` | Cells the seller will carry beyond what has been paid for |
| contact record | length, bytes | Present if directly reachable |
| whitelist | `u16` count, then entries | Present if a proxy and not open |
| signature | 64 bytes | |

**Host names.** A host name is at most 253 bytes of lowercase ASCII letters, digits, hyphens, and dots, in labels of 1 to 63 bytes, with no trailing dot. Internationalized names are in their ASCII-compatible form [40]. An IP address literal in any notation is not a host name. The customer sends names in this form, and a proxy refuses a name that is not in it instead of correcting it.

**Whitelist entries.** An entry is a pattern and a list of ports. A pattern is either a host name, which matches only itself, or `*.` followed by a host name, which matches any name formed by adding one or more labels to the left of it and does not match the name itself. There is no other wildcard. An empty port list means port 443. A whitelist holds at most 1,024 entries. An open proxy publishes no whitelist but may still limit ports, and a customer learns of a refused port from the reason in END.

A match is decided on the name in BEGIN alone. The proxy connects to whatever address its own resolver returns for that name. Because it forwards an encrypted session that it cannot read, a proxy cannot confirm which site is finally served when many sites share an address. A proxy may require that the first bytes of a stream are a TLS client greeting and, where the greeting carries a server name in the clear, that it equals the name in BEGIN.

### G.10 Link Control Between Peddlers

Two Peddlers joined by a Market link exchange CONTROL cells on route 0. The body uses the payload layout of [G.5](#g5-relay-cells) without encryption beyond that of the link.

| Message | Data | Purpose |
|---|---|---|
| MEDALLION | current Medallion | Sent each cycle ([Section 5.4](#54-medallions-in-the-market)) |
| JOIN | founding Medallion, proposed routing table, the three proofs of [Section 5.5](#55-signed-routing-and-eclipse-attacks) as lists of signed routing tables | Request to be admitted as a forced connection |
| JOIN_SIGNED | signature over the proposed table | Admission |
| TABLE | signed routing table | Notice that the sender's table has changed |
| LEAVE | none | The sender's position is about to expire |

### G.11 What This Version Leaves Open

- The compact encoding of an Equihash solution, which depends on parameters not yet fixed.
- Burn profiles other than a constant rate.
- The messages of the bootstrapping service ([Appendix B.3](#b3-firewall-circumvention)).
- Carrying Solana queries over a chain ([Section 11.4](#114-securing-solana-traffic)).
- How the first Peddlers of a new Market admit one another, since the procedure of [Section 5.5](#55-signed-routing-and-eclipse-attacks) assumes a Market already exists.
- Services other than a TLS connection to a named host. A proxy in this version carries nothing else, and in particular carries no UDP.
- Who signs the service descriptor of a seller that has no position in the Market, and so no Medallion key. The first implementation signs it with the continuity key, which is the key a customer holding the seller's contact record already trusts.
- The Medallion's proof-of-work in full. [Appendix C](#appendix-c-medallion-engineering-specification) does not name the hash function inside Equihash, and gives no way to try again when a seed has no solution, which happens for a sizable share of seeds. The first implementation uses BLAKE2b personalized with `FSP1/pow` and the two parameters, and adds a 32-bit nonce that is hashed after the seed and carried at the front of the solution. It also hashes the address, but not the seed, with the `medallion` tag. All three choices need review.
- How a seller treats a route that has passed its credit limit, beyond refusing commands. The first implementation closes the route when it is next asked to forward a cell, and goes on accepting tickets.
- Which price applies to which cell. The first implementation charges the proxy price for cells that carry stream commands and the relay price for all others.
- Reason codes for CLOSE and status codes for LINKED beyond zero and nonzero.
- The size of the stream window ([G.8](#g8-streams)). A stream's rate cannot exceed its window divided by the round-trip time, and a seller may have to hold a full window for a stream whose far side has stopped reading. The first implementation raised the window from 256 cells to 1,024 after measuring 2 MB a second at most over a 115 ms path. A window that the two ends agree on, or that grows with use, may serve better than any constant.

### G.12 Details Fixed by the First Implementation

The points below were left unstated above and had to be decided in order to write code. They are recorded here so that the specification and the implementation agree. All are provisional.

**Addresses as integers.** For the arithmetic of [Section 5.3](#53-routing-structure), a 32-byte address is read as a little-endian integer, like every other integer in the protocol. The Peddler nearest a target point is the first Peddler at or after it, going around the ring in the direction of increasing address. In navigation ([G.6](#g6-building-a-chain)), the listed Peddler nearest the target is the one from which the distance to the target is least, and navigation ends when that distance is no less than the distance from the Peddler that supplied the table.

**Routing tables.** A table lists its entries in order of increasing distance from its owner, and never lists its owner or lists a Peddler twice. The cycle of issue is no earlier than the owner's founding cycle and no later than the present cycle. A current Medallion is accepted if it is for the present cycle or the one before it.

**Sealed payloads.** The output of `secretbox` is laid out as in NaCl: the 16-byte authenticator, then the ciphertext. A seller's counter for a direction counts every RELAY cell it handles in that direction on the route, whether or not the cell was sealed with its end key, and the count before a cell is that cell's nonce.

**Ratchet tickets.** The customer's counter for a seller's ratchet key advances with each ticket sealed. The seller's advances only when a ticket opens, so that a sealed ticket which fails to open does not cause every later one to fail.

**Messages.** DATA is never fragmented. A message of any other command is at most 40,960 bytes after reassembly. A node treats a fragment whose command or stream differs from the message in progress as an error.

**Burning.** A rate of zero ends burning, and cells that were waiting are sent at once. A seller refuses, with ERROR, a rate above a limit of its own choosing or a profile it does not know, and sends no answer to a BURN it accepts. Filler cells are charged for like any others, and a seller originates none on a route that has passed its credit limit. A seller that falls behind its schedule sends at most one twentieth of a second's cells at once and gives up the rest of the time lost, since a burst would itself be a signal.

**Command data.** The fields of each command are concatenated in the order listed in [G.6](#g6-building-a-chain) to [G.8](#g8-streams), with these particulars:

| Command | Particulars |
|---|---|
| EXTEND | The target is a type (`u8`) followed by a 32-byte address if the type is 0, or a link handle (`u16`) if it is 1 |
| ACCEPT | Purpose is 0 for a service link and 1 for a Market link |
| LINKED | Status is 0 if the link formed |
| RATCHET_PUT | The sealed ticket is 272 bytes: a ticket and its authenticator |
| BEGIN | The host name is preceded by its length as a `u16` |
| END | Reason: 0 finished, 1 refused by policy, 2 name not found, 3 address not public, 4 connection failed, 5 protocol error |
| ERROR | Code: 1 malformed, 2 route not in credit, 3 not offered by this seller, 4 no such target, 5 route already extended, 6 extension failed, 7 ticket not acceptable, 8 out of resources |

**Service descriptor.** The contact record's length is 0 when the seller is not directly reachable, and the whitelist's count is 0 when the seller is not a proxy or is an open one. A whitelist entry is a pattern, as a length (`u16`) and bytes, then a count of ports (`u8`, at most 16) and the ports as `u16`. A descriptor lists at most 8 payment programs. A descriptor whose fields contradict its roles is refused.

**Link descriptions.** User name fragments and passwords are at most 256 bytes, and a description carries at most 16 candidates. A signed description is good for 150 slots from the slot at which it was made.

**Connectivity-check credentials.** The hexadecimal digits of [G.2](#g2-links) are lowercase, and the client's fragment $u$ is hashed as its 16 ASCII characters.
