#  Lab: MITRE ATT&CK - Exfiltration

# Objective

Utilize Wireshark to identify the Exfiltration Over Command and Control (C2) Channel technique within packet captures. Learn to detect exfiltration activity and understand how this specific technique manifests in packet data.

Lab Preparation
Download the file Exfiltration.zip
SHA256: 0197598AF7C6495D0C8A5A41D1D7BF117266C9DB3614B926235A93E505EF55BF
Wireshark installed and configured (I am using version 4.2.4)

# Lab: DNS Exfiltration Analysis

## Lab Answers

**1) What date & time did the exfiltration occur? (UTC)?**  
- **Answer:** 2024-02-03 16:22:08 UTC  

**2) What was exfiltrated and what was in it?**  
- **Answer:** File: `passwords.txt`  
  - Content: `My_P@ssw0rd_!$_$uP3r_$3cUR3`  

---

## Recap of Findings
- The top conversation IPs turned out to be **benign activity**.  
- Two internal hosts were found listening on **port 53**:  
  - Domain Controller  
  - Machine with IP `192.168.100.101`  
- **Exfiltration occurred via DNS**, where a file named `passwords.txt` containing a password was sent from:  
  - Source: `192.168.100.200`  
  - Destination: `192.168.100.101`  

---

## Lab Takeaways
- Attackers can use different methods for **data exfiltration**.  
- In this lab, the technique was **DNS Exfiltration**, which is often used to blend in with normal traffic.  

### Detection Strategies:
- **Monitor DNS queries** for unusually long lengths.  
  - Example: `google.com` = 10 characters  
  - Malicious DNS queries in this case contained **hexadecimal values** that far exceeded typical lengths.  
- A possible detection rule: **flag any DNS queries longer than 30 characters**.  
  - Expect some false positives — analysis is required to confirm.  

### Key Notes:
- Sorting by **bytes in the conversation tab** does **not always indicate malicious activity**.  
- The real clue was discovering **two hosts listening on port 53**, which stood out as unusual.  
- As a defender, it’s essential to *baseline*:  
  - Know which services are active in your environment.  
  - Understand what is “normal” so anomalies can be spotted quickly.
 
# Lab Step-By-Step

Like each time we will head over to the MITRE ATT&CK framework. Under the tactic Exfiltration, we see the technique called Exfiltration Over C2 Channel. This is a technique attackers use to exfiltrate data while blending in with legitimate traffic.

<img width="494" height="154" alt="1" src="https://github.com/user-attachments/assets/751ececd-3b7f-4e28-a6fb-fe18f6ea1105" />

## Capture File Properties

Open the PCAP file **Exfiltration.pcap** in Wireshark and review the **Capture File Properties**.  

- **First Packet:** 2024-02-03 16:20:20 UTC  
- **Last Packet:** 2024-02-03 16:22:42 UTC  
- **Duration:** 2 minutes and 22 seconds  

<img width="499" height="129" alt="2" src="https://github.com/user-attachments/assets/d3f04e7b-8ced-482a-9849-00048e52943f" />

## Protocol Hierarchy

Next, we will examine the **Protocol Hierarchy** in Wireshark.  

When investigating **exfiltration**, the main objective is data being sent back to an attacker’s server.  
Ask yourself: **Which protocols could achieve this?**  

Some common ones include:  
- **SMB**  
- **DNS**  
- **HTTP**  
- **ICMP**  

These are often leveraged by attackers for data transfer because they can blend in with normal network traffic.  

<img width="809" height="341" alt="3" src="https://github.com/user-attachments/assets/5c690bde-9ed7-45ea-8315-5242fac3d690" />

Next, looking at Conversations for IPv4 addresses and sorting it by bytes. We see the top IPs are 184.150.49.96 and 172.217.1.14

<img width="579" height="204" alt="4" src="https://github.com/user-attachments/assets/c9f8e7ba-a328-4191-ad88-2b087d4dad07" />

Take a look at TCP as well. We see ports 80 & 443 have the most packets and are associated with the external IPs we saw earlier.

<img width="693" height="203" alt="5" src="https://github.com/user-attachments/assets/e5ced785-e191-4772-9bc7-062a1cab7fec" />

##  Check UDP Traffic

Next, review the **UDP traffic**.  

- **Port 443** → Used by **QUIC** (Quick UDP Internet Connections) protocol.  
- **Port 53** → Used by **DNS**.  

When scrolling down, we observe:  
- **8.8.8.8** → Google DNS (expected).  
- **192.168.100.101** → Internal DNS server (expected).  
- **192.168.100.245** → Also listening on port 53 (**unexpected**).  

⚠️ Having **two internal hosts with port 53 open** is unusual and worth further investigation. This anomaly may indicate a **rogue or compromised DNS service** being used for exfiltration.  

<img width="684" height="184" alt="6" src="https://github.com/user-attachments/assets/3fb9fd5d-3177-492d-94ec-483e2e696a9d" />
<img width="819" height="636" alt="7" src="https://github.com/user-attachments/assets/35677e8d-9684-402c-817e-9c2c3fa61e2b" />

With that in mind, we will perform a quick OSINT check on the two external IPs. 184.150.49.96 was not reported for any abuse as of recording and belongs to Bell Canada.

<img width="617" height="320" alt="8" src="https://github.com/user-attachments/assets/ccc7b6d0-fc67-4a1a-a907-8073367c00f1" />

172.217.1.14 has been reported twice and belongs to Google.

<img width="625" height="510" alt="9" src="https://github.com/user-attachments/assets/dd54d7f6-103e-4652-bb58-ba41b7503f2c" />

## Filtering for Suspicious IP Traffic

I applied a filter for the IP **184.150.49.96** in Wireshark to analyze its activity.  
- Result: **11,267 events** were observed.  
- Most of this traffic was identified as **HTTP traffic**.  

To dive deeper, I right-clicked on **packet #33** (the first `GET` request) and selected **Follow → HTTP Stream**.  

This allowed me to reconstruct the entire conversation between the client and server, making it easier to identify any suspicious data being transmitted.  

<img width="1253" height="621" alt="10" src="https://github.com/user-attachments/assets/575b899e-657d-4d80-8a8e-d4b0d9df53d4" />
<img width="835" height="508" alt="11" src="https://github.com/user-attachments/assets/36394e3e-af44-4c9a-b3ce-149870fffec3" />

## Reviewing Traffic to 172.217.1.14

Next, I filtered for the IP **172.217.1.14**.  
- Result: **4,050 events** were observed.  
- The traffic appeared to be **encrypted**, using **TLS** and **QUIC** protocols.  

To identify the server, I analyzed the **Client Hello** packet (similar to a method I used in a previous lab).  
- The server name was revealed as: **youtube.com**.  

✅ Conclusion: This activity was **legitimate traffic**, not malicious.  

<img width="837" height="575" alt="12" src="https://github.com/user-attachments/assets/10acef57-4406-420a-aeb8-30fc82de2d2e" />

##  Investigating Internal IP 192.168.100.245

From the **UDP Conversations**, I noted unusual DNS activity, particularly that **two internal IPs were listening on port 53**.  

Focusing on the internal IP **192.168.100.245**:  
- Result: **173 events** were observed.  
- The traffic primarily consisted of **DNS requests**.  

⚠️ Since multiple internal hosts exposing **port 53 (DNS)** is not normal in most environments, this raised suspicion of potential misuse — possibly being leveraged for **DNS exfiltration**.  

<img width="1342" height="636" alt="13" src="https://github.com/user-attachments/assets/d06be4e5-a403-48f1-8625-9d0cd4dd4daf" />

### What is LDAP?
**LDAP (Lightweight Directory Access Protocol)** is a protocol used to query and manage directory services.  
Think of it as a "phone book" for networks – it stores information like users, computers, groups, and policies so that systems can look them up and authenticate properly.  

### Observing LDAP and Domain Controller Activity
While reviewing the traffic for `192.168.100.245`, we noticed **LDAP queries** over port 389.  
This is a strong indicator that the host could be a **Domain Controller (DC)**, since DCs commonly use LDAP to handle authentication and directory lookups.

Looking further, in **packet 39674**, we also saw **SMB traffic**, which confirmed that the host `192.168.100.245` is indeed the **domain controller** named `MYADDC`.  

This behavior is expected and considered **normal activity**, because by default:
- Domain Controllers provide **LDAP services** for authentication and directory queries.
- Domain Controllers also act as **DNS servers**, helping systems resolve hostnames within the network.
  
**LDAP (Lightweight Directory Access Protocol)** is a protocol used to query and manage directory services.  
Think of it as a "phone book" for networks – it stores information like users, computers, groups, and policies so that systems can look them up and authenticate properly.  

### What is a Domain Controller?
A **Domain Controller (DC)** is a Windows server that responds to security authentication requests within a domain.  
It’s responsible for:
- Validating logins (username + password).
- Enforcing security policies.
- Acting as a DNS server by default to help devices locate resources in the network.  

📌 In short: **LDAP runs on the Domain Controller to provide authentication and directory lookups**, which is why seeing LDAP queries on port 389 from `192.168.100.245` makes sense in our lab.  

### Quick Protocol Comparison

| Protocol | Port | Purpose | Typical Use in Domain Controller |
|----------|------|---------|-----------------------------------|
| **LDAP** | 389  | Directory lookups & authentication | Used to authenticate users and query Active Directory. |
| **SMB**  | 445  | File and printer sharing | Enables DC to share files and administrative shares (e.g., SYSVOL, NETLOGON). |
| **DNS**  | 53   | Name resolution | Resolves hostnames to IPs within the AD environment. |

👉 If a DC is compromised, the attacker essentially “owns” the environment.
Detection and monitoring should always include:

-Access to SYSVOL/NETLOGON shares.

-Unusual changes to Group Policy Objects (GPOs).

-Suspicious accounts added to Domain Admins.


##  Investigating Internal IP 192.168.100.101

Check the other internal IP 192.168.100.101. We only have 2 events. Looking at the information under the info column. This query request looks highly suspicious for a couple of reasons. First a request being extremely long in length can indicate a domain generated algorithm (DGA) used for nefarious purposes and second, it does not look like a normal query request compared to the requests we saw from 192.168.100.245. => Follow the stream for this DNS request.

<img width="1339" height="755" alt="16" src="https://github.com/user-attachments/assets/3eb1fbca-5e39-41e9-81e0-15b5162c465f" />

We see a text file called passwords.txt and a bunch of random numbers and characters separated by a dash which could indicate hex characters.

<img width="772" height="55" alt="17" src="https://github.com/user-attachments/assets/f0085dc5-d318-44d5-abff-cc7b63c541da" />

Lets copy all of the random numbers & characters that were requested and head over to CyberChef.

<img width="778" height="82" alt="18" src="https://github.com/user-attachments/assets/e94edc72-3674-4947-a5da-3736b64efac9" />

Then we need to clean up the text by removing any dashes, colons and periods, and use the "From Hex" operation. Under the output section we see a decoded text.

<img width="788" height="346" alt="19" src="https://github.com/user-attachments/assets/1478b8bc-5e27-451a-9b67-6f48296980e7" />

Here's our exfiltrate .txt and content.
