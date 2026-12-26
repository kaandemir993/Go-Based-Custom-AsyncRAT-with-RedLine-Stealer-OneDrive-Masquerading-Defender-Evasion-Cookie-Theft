## 1. Customized AsyncRAT – Process Masquerading (OneDrive.exe) & C2 Infrastructure Identification (nxbase.im)

Dynamic network capture in FakeNet-NG reveals a customized AsyncRAT payload masquerading under the legitimate process name OneDrive.exe (PID 10244). While initial outbound TCP requests are redirected to local loopback (127.0.0.1:1912) due to the analysis environment routing, DNS telemetry captured from svchost.exe (PID 2376) exposes the malware's real Command & Control (C2) destination: nxbase.im. Historical threat intelligence and infrastructure pivoting also associate this domain and pattern with Adaptix C2 framework operations.

### Key Observations:

**Process Masquerading as OneDrive**:

The payload executes as OneDrive.exe (PID 10244), abusing the default cloud storage binary name to bypass application whitelisting and evade user suspicion.

**Loopback Routing & C2 Domain Discovery**:

**OneDrive.exe (PID 10244) attempts outbound connections to TCP 127.0.0.1:1912, testing localized listener bindings**.
**Concurrently, svchost.exe (PID 2376) issues DNS queries for nxbase.im (at 12/24/26 06:09:09 PM and 06:09:35 PM), revealing the actual external C2 domain targeted by the RAT**.

### Why This Matters:

**Infrastructure Attribution (nxbase.im & Adaptix C2): Identifying nxbase.im reveals the core C2 hub for this AsyncRAT variant. Known ties to Adaptix C2 and customized RAT campaigns signify an active, managed threat infrastructure rather than script-kiddie deployments**.
**Deceptive Process Naming (OneDrive.exe): Operating directly as OneDrive.exe allows the binary to blend into typical Windows environments where OneDrive frequently establishes persistent background network connections.**
**Network Evasion Mechanics: The combination of loopback port bindings (1912), standard DNS queries routed through svchost.exe (nxbase.im), and interleaved Microsoft telemetry domains is designed to mask the C2 handshake from perimeter security filters.**

### Visual Reference:

![asyncrat_fakenet_onedrive](images/asyncrat_fakenet_onedrive_masquerade_nxbase_c2.jpeg)


## 2. Customized AsyncRAT – Go-Based Code Structure, ProgramData\OneDrive.exe Masquerading & Scheduled Task Persistence

Pseudo-C analysis (sub_4e9620) in Binary Ninja reveals that, unlike the classic .NET architecture, this customized AsyncRAT variant is compiled in Go (Golang). For persistence and evasion, it stages itself at C:\ProgramData\OneDrive.exe and registers a Windows Scheduled Task disguised as \Microsoft\Windows\Scheduled\Maintenance_51C841.

### Key Observations:

**Go (Golang) Compilation Artifacts**:

**Strings inside sub_4e9430, including fork/exec#execwaitinterruptbus, format specifiers (%v, %q), and concatenated API strings (MoveFileW, WriteFile, WSASendTo), confirm that this sample is a custom Go-based AsyncRAT variant**.
Parameters such as --child-1, --child-2, and --child-3 further indicate a multi-stage child process execution workflow.

**ProgramData Staging & Scheduled Task Persistence**:

**The code explicitly contains the template string: "literal C:\ProgramData\OneDrive.exe/\Microsoft\Windows\Scheduled\Maintenance_51C841 placeholder still present in template (targetPath=%q taskName=%q)"**

The malware masquerades as OneDrive.exe inside C:\ProgramData\ and establishes persistence under the guise of a legitimate system maintenance task (\Microsoft\Windows\Scheduled\Maintenance_51C841).

### Why This Matters:

**Custom Go Infrastructure: Moving away from AsyncRAT's standard .NET codebase to Go complicates static signature-based detection and confirms this sample is a custom-compiled variant.**
**Abuse of Legitimate Names & Paths: Combining the OneDrive.exe binary name with the Maintenance_51C841 task name is designed to blend in and evade scrutiny from system administrators and basic security rules.**

### Visual Reference:

![asyncrat_binary_ninja_go](images/asyncrat_binary_ninja_go_persistence_onedrive.jpeg)


## 3. AsyncRAT – Windows Defender (MpCmdRun.exe) Interaction & Exclusion / Evasion Artifacts

Pseudo-C analysis (sub_4eac00) in Binary Ninja reveals that this customized Go-based AsyncRAT variant directly targets MpCmdRun.exe, the Windows Defender command-line utility. The binary contains both the default installation path (C:\Program Files\Windows Defender\MpCmdRun.exe) and a wildcard path covering updated platform directories (C:\ProgramData\Microsoft\Windows Defender\Platform\*\MpCmdRun.exe).

### Key Observations:

**Targeted Windows Defender Paths (sub_4eac00)**:

**The call to sub_4ca2c0 explicitly references C:\Program Files\Windows Defender\MpCmdRun.exe (length parameter 0x2e)**.
**The call to sub_4e1380 uses the wildcard path C:\ProgramData\Microsoft\Windows Defender\Platform\*\MpCmdRun.exe (length parameter 0x41) to locate the utility across dynamic versioned folders**.

**Go Runtime Context**:

Concatenated string blocks displaying os: unexpected result from WaitForSingleObject, runtime.AddCleanup, and runtime.SetFinalizer confirm that this interaction is managed directly within the custom Go build.

### Why This Matters:

**Defender Exclusions & Defense Evasion: MpCmdRun.exe is a critical built-in utility (LOLBin) used to manage scans, signature updates, and exclusions/configurations in Windows Defender. Hardcoding these paths indicates the malware interacts with the tool to weaken real-time protection, verify security product status, or add itself (or C:\ProgramData\OneDrive.exe) to Defender exclusions.**
**Dynamic Version Support (Platform\*): Defining both the legacy Program Files path and the Platform\* pattern provides a resilient evasion mechanism designed to locate and invoke the latest MpCmdRun.exe binary across different Windows 10/11 builds.**

### Visual Reference:

![asyncrat_binary_ninja_mpcmdrun](images/asyncrat_binary_ninja_mpcmdrun_defender_evasion.jpeg)


## 4. Customized AsyncRAT – Embedded RedLine Stealer Capabilities & System Reconnaissance Strings (OneDrive.exe, PID 11052)

Dynamic memory string inspection of the masqueraded OneDrive.exe (PID 11052) process in Process Hacker surfaces a cluster of networking, identity, and system-profiling references aligned with the sample's embedded RedLine Stealer functionality. Alongside host and username extraction routines, the memory dump exposes TLS/SSL socket framing, URI/authentication scheme handling, and process/system timing APIs commonly used for victim fingerprinting and C2 beaconing.

### Key Observations:

**Host, User & Peer Profiling (OneDrive.exe, PID 11052)**:

**m_username**, **ExtractHostname**, **gethostbyname**, and **getpeername** – indicators tied to collecting the victim's username, resolving hostnames, and retrieving remote/peer network identities.

**Network, TLS & Scheme Handling**:

**net_ssl_io_frame**, **net_listener_scheme**, **authenticationScheme**, **get_RequestScheme**, **and cookedUriScheme** – references indicating encrypted SSL/TLS framing, listener management, and HTTP/URI request authentication handling for C2 communications.

**System Time, Keep-Alive & Process Telemetry**:

**GetSystemTimeAsFileTime**, **lpSystemTimeAsFileTime**, **get_LocalDateTime**, **ToUniversalTime**, **expireTime**, and **keepAliveTime** – routines used for timestamping stolen logs, managing **session expiration**, and maintaining C2 keep-alive intervals.
**ProcessPrivilegedProcessorTime**, **ProcessTotalProcessorTime**, and **ProcessUserProcessorTime** – process performance and CPU timing queries useful for environment profiling or anti-analysis 
checks.

### Why This Matters:

**Hybrid RAT + Infostealer Footprint: Combining RedLine Stealer-style victim profiling (m_username, ExtractHostname, gethostbyname) with AsyncRAT's persistent OneDrive.exe execution highlights a multi-purpose payload capable of both remote access and credential/system harvesting.**
**C2 Framing & Session Management: Strings such as net_ssl_io_frame, authenticationScheme, and keepAliveTime point to structured, encrypted C2 traffic management designed to keep the session alive while exfiltrating host telemetry.**
**Environment & Process Reconnaissance: Querying processor times (ProcessTotalProcessorTime, ProcessUserProcessorTime) and system clock values (GetSystemTimeAsFileTime, ToUniversalTime) supports both accurate victim log generation and basic sandbox/timing awareness.**

### Visual Reference:

![asyncrat_redline_onedrive](images/asyncrat_redline_onedrive_memory_recon_strings.jpeg)


## 5. AsyncRAT – Embedded RedLine Stealer Cookie Harvesting, WebSocket C2 & Network Enumeration Strings (OneDrive.exe, PID 11052)

Dynamic memory string inspection of the masqueraded OneDrive.exe (PID 11052) process in Process Hacker confirms that the embedded RedLine Stealer payload targets session cookies, parses and adds them to a network container, and stages them over WebSocket/SSL handshakes to the C2 channel. The same memory block also exposes network reconnaissance APIs that query active TCP/UDP connection tables alongside dynamic code invocation (DynamicInvoke) artifacts.

### Key Observations:

**Cookie Harvesting & Parsing Indicators (OneDrive.exe, PID 11052)**:

**sessionCookie** – reference directly targeting browser or application session cookies.
**net_container_add_cookie** – indicates the routine for loading harvested cookies into an HTTP/network container prior to C2 exfiltration.
**matchOnlyPlainCookie** – points to filtering and parsing logic for standard/plaintext cookie structures.
**set_EndOfCookie** – reference managing boundary handling during cookie parsing/reading.

**WebSocket, SSL Handshake & C2 Transport**:

**WebSocketBeginServerHandshake**, **WebSocketEndServerHandshake**, **WebSocketEndClientHandshake**, and **isWebSocketHandshake** – persistent, bidirectional WebSocket-based C2 communications.
**net_ssl_io_handshake** – encrypted TLS/SSL channel establishment.

**Network Enumeration, Dynamic Invocation & Cache/Config**:

**GetExtendedTcpTable**, **GetTcpTable**, **GetExtendedUdpTable**, and **GetUdpTable** – network reconnaissance APIs used to enumerate active TCP and UDP connections/ports on the host.

DynamicInvoke – runtime dynamic method/payload invocation (reflection or obfuscated payload execution).

**get_ConfigTable**, **XmlNameTable**, **get_DefaultCache**, **requestCache**, **and net_log_cache_control_no_cache** – configuration and caching routines.

### Why This Matters:

 **RedLine Stealer Cookie-Theft Workflow: Seeing sessionCookie, matchOnlyPlainCookie, set_EndOfCookie, and net_container_add_cookie clustered together confirms that the sample operates not only as AsyncRAT, but also as a RedLine Stealer component focused on session hijacking.**
 **Hybrid C2 & Evasion Flexibility: Combining WebSocket handshake routines (WebSocketEndClientHandshake, net_ssl_io_handshake) with DynamicInvoke points to an encrypted, dynamic, and harder-to-detect C2 and execution infrastructure.**
 **Host Network Reconnaissance: APIs such as GetExtendedTcpTable and GetExtendedUdpTable enable the malware to map active connections, open ports, or security tools running on the infected host.**

 ### Visual Reference:

 ![asyncrat_redline_onedrive_cookies](images/asyncrat_redline_onedrive_cookies_websocket_strings.jpeg)


 ### Conclusion
 
This customized Go-based AsyncRAT variant demonstrates a multi-stage hybrid threat combining process masquerading (OneDrive.exe in C:\ProgramData\), scheduled-task persistence (\Microsoft\Windows\Scheduled\Maintenance_51C841), Windows Defender (MpCmdRun.exe) interaction, and encrypted C2 communications (nxbase.im, historically linked to Adaptix C2). Dynamic memory inspection confirms embedded RedLine Stealer capabilities—most notably victim profiling, active network enumeration, and session-cookie harvesting—making this sample capable of both persistent remote access and targeted credential/session theft.

## Summary of Findings

**Masquerading & Persistence**: Compiled in Go (Golang) rather than standard .NET, staging at C:\ProgramData\OneDrive.exe and registering \Microsoft\Windows\Scheduled\Maintenance_51C841 for persistence.
**Defense Evasion**: Hardcodes both C:\Program Files\Windows Defender\MpCmdRun.exe and C:\ProgramData\Microsoft\Windows Defender\Platform\*\MpCmdRun.exe to interact with Windows Defender for potential exclusion manipulation or status checks.
**C2 Infrastructure & Obfuscation**: Masks network activity alongside Microsoft telemetry domains and loopback routing (127.0.0.1:1912), while resolving its real C2 domain nxbase.im via svchost.exe and utilizing WebSocket/SSL framing.
**Embedded RedLine Stealer Capabilities**: Memory strings inside OneDrive.exe expose host reconnaissance (m_username, ExtractHostname, gethostbyname, GetExtendedTcpTable), dynamic invocation (DynamicInvoke), and a complete cookie-theft workflow (sessionCookie, matchOnlyPlainCookie, set_EndOfCookie, net_container_add_cookie).

The analyzed AsyncRAT sample is available on MalwareBazaar for those who wish to conduct their own analysis:

[AsyncRat Sample on MalwareBazaar](https://bazaar.abuse.ch/sample/89559d7118c3c8dd870c5b36270218c324d9a0dc4a8792637c3ab4d018eddc93)

**Tools Used:** "FakeNet-NG" , "Process Hacker" , "Binary Ninja"
