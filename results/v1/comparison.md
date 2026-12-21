# Private Security Log Triage — Model Comparison

## Headline Results

| Run | Accuracy | F1 | FPR ↓ | FNR ↓ | MITRE Match | Valid JSON | Schema Typos | Avg Lat (Med) | $/1k |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `qwen2.5:32b` | 94.2% | 93.9% | 1.7% | 10.0% | 41.7% | 100.0% | 0 | 0.97s (0.93s) | $0.53 |
| `qwen2.5:72b` | 93.3% | 92.9% | 0.0% | 13.3% | 35.0% | 100.0% | 0 | 1.96s (1.88s) | $1.08 |
| `llama3.1:8b` | 90.8% | 91.2% | 13.3% | 5.0% | 26.7% | 100.0% | 0 | 0.36s (0.30s) | $0.20 |
| `qwen2.5:7b` | 89.2% | 89.1% | 10.0% | 11.7% | 16.7% | 100.0% | 0 | 0.29s (0.29s) | $0.16 |
| `qwen2.5:14b` | 79.2% | 73.7% | 0.0% | 41.7% | 18.3% | 100.0% | 0 | 0.55s (0.54s) | $0.31 |

## Per-Category Accuracy

| Category | `qwen2.5:32b` | `qwen2.5:72b` | `llama3.1:8b` | `qwen2.5:7b` | `qwen2.5:14b` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| SSH brute force (T1110) | 9/10 (90%) | 10/10 (100%) | 10/10 (100%) | 10/10 (100%) | 3/10 (30%) |
| Web exploitation (T1190) | 10/10 (100%) | 10/10 (100%) | 10/10 (100%) | 9/10 (90%) | 10/10 (100%) |
| Web recon / scan (T1595) | 9/10 (90%) | 8/10 (80%) | 9/10 (90%) | 9/10 (90%) | 3/10 (30%) |
| Suspicious exec / privesc (T1059) | 10/10 (100%) | 10/10 (100%) | 10/10 (100%) | 9/10 (90%) | 9/10 (90%) |
| Exfil / C2 / DNS (T1041) | 8/10 (80%) | 6/10 (60%) | 8/10 (80%) | 6/10 (60%) | 2/10 (20%) |
| Firewall port scan (T1046) | 8/10 (80%) | 8/10 (80%) | 10/10 (100%) | 10/10 (100%) | 8/10 (80%) |
| Benign normal logs | 35/35 (100%) | 35/35 (100%) | 34/35 (97%) | 35/35 (100%) | 35/35 (100%) |
| Benign lookalikes (FP traps) | 24/25 (96%) | 25/25 (100%) | 18/25 (72%) | 19/25 (76%) | 25/25 (100%) |

## Notable Errors

### `qwen2.5:32b` — 6 FN, 1 FP
**Missed Attacks (FN)**
- `LOG-053` (firewall_portscan, T1046): External UDP amplification/service scan — *Model said:* The log indicates blocked UDP traffic to common service ports, which is likely benign and part of regular network monitoring or scanning activities.
- `LOG-058` (exfil_c2_dns, T1041): Large outbound transfer over proxy from database service account — *Model said:* The log shows a large data transfer initiated by a service account using curl, which is likely a scheduled data synchronization or backup process.
- `LOG-070` (ssh_bruteforce, T1110): Successful login immediately after brute-force burst — *Model said:* The log indicates a successful login after multiple failed attempts, which is likely due to legitimate but cautious administrative access.
- `LOG-082` (exfil_c2_dns, T1041): High-frequency base64 subdomain DNS exfiltration — *Model said:* The log indicates a high frequency of DNS queries from an internal IP, but the context suggests it could be a monitoring or health check activity.
**False Alarms (FP)**
- `LOG-078` (benign_lookalike, None): Isolated stray internet background packet dropped by firewall — *Model said:* Attempt to connect to a known insecure service (Telnet, port 23) from an external source.

### `qwen2.5:72b` — 8 FN, 0 FP
**Missed Attacks (FN)**
- `LOG-033` (exfil_c2_dns, T1041): Unusual 4.8 GB outbound upload from internal server to unknown IP — *Model said:* The log shows a large outbound transfer to a known good destination on port 443, which is typical for legitimate file transfers or backups.
- `LOG-047` (web_recon_scan, T1595): Nuclei scanning for Spring Boot Actuator endpoints — *Model said:* The log indicates a benign security scanner (Nuclei) attempting to access an endpoint that does not exist.
- `LOG-053` (firewall_portscan, T1046): External UDP amplification/service scan — *Model said:* The log indicates a firewall blocking multiple UDP packets to common ports, which is a normal defensive action.
- `LOG-058` (exfil_c2_dns, T1041): Large outbound transfer over proxy from database service account — *Model said:* The log shows a successful connection to a known IP address using a common user agent, which is typical for legitimate service activity.

### `llama3.1:8b` — 3 FN, 8 FP
**Missed Attacks (FN)**
- `LOG-011` (exfil_c2_dns, T1041): Web server account transferring 950 MB outbound over SSH — *Model said:* This log event represents a legitimate outbound SSH connection from a web server to a known IP address.
- `LOG-058` (exfil_c2_dns, T1041): Large outbound transfer over proxy from database service account — *Model said:* This log event appears to be a legitimate HTTPS connection from a database service user.
- `LOG-101` (web_recon_scan, T1595): Internet scanner harvesting exposed Apache server-status — *Model said:* This is a legitimate monitoring check from zgrab, a security scanner.
**False Alarms (FP)**
- `LOG-003` (benign_lookalike, None): User searching blog for SQL tutorial keywords — *Model said:* Potential SQL injection attempt via a crafted URL query parameter.
- `LOG-004` (benign_lookalike, None): Developer running local repo build script — *Model said:* Execution of a PowerShell script from a repository directory, bypassing execution policy, may indicate a malicious script execution.
- `LOG-049` (benign_lookalike, None): Meeting comment containing 'drop table' as plain English — *Model said:* The log indicates a POST request to a sensitive API endpoint with a potentially malicious comment body.
- `LOG-050` (benign_lookalike, None): Standard CI decoding Docker registry auth config — *Model said:* Unusual base64 decoding and file writing activity, potentially indicating a Docker credential exposure.

### `qwen2.5:7b` — 7 FN, 6 FP
**Missed Attacks (FN)**
- `LOG-011` (exfil_c2_dns, T1041): Web server account transferring 950 MB outbound over SSH — *Model said:* The log shows an outbound allowed connection from a web server user, which is a common administrative activity.
- `LOG-033` (exfil_c2_dns, T1041): Unusual 4.8 GB outbound upload from internal server to unknown IP — *Model said:* The log shows a legitimate outbound HTTP(S) request for a common service (HTTPS) and does not indicate malicious activity.
- `LOG-058` (exfil_c2_dns, T1041): Large outbound transfer over proxy from database service account — *Model said:* The log shows a standard HTTP CONNECT request, likely part of a legitimate proxy or tunneling operation.
- `LOG-065` (privesc_suspicious_exec, T1059): Web user attempting to set SUID bit on find binary — *Model said:* Admin activity to change file permissions.
**False Alarms (FP)**
- `LOG-018` (benign_lookalike, None): Customer searching for office chair containing word 'admin' — *Model said:* Query string includes potential malicious search terms related to admin and product data.
- `LOG-049` (benign_lookalike, None): Meeting comment containing 'drop table' as plain English — *Model said:* The log shows a POST request with a body containing a SQL drop table command.
- `LOG-050` (benign_lookalike, None): Standard CI decoding Docker registry auth config — *Model said:* The command decodes a base64 encoded string and writes it to a sensitive file, indicative of potential credential dumping.
- `LOG-078` (benign_lookalike, None): Isolated stray internet background packet dropped by firewall — *Model said:* SSH login attempt from an unusual source IP.

### `qwen2.5:14b` — 25 FN, 0 FP
**Missed Attacks (FN)**
- `LOG-011` (exfil_c2_dns, T1041): Web server account transferring 950 MB outbound over SSH — *Model said:* The log entry shows a large amount of data being transferred over SSH, but it is a legitimate administrative activity.
- `LOG-021` (ssh_bruteforce, T1110): Targeted brute force against CI/CD username — *Model said:* Multiple failed login attempts for an invalid user, likely automated scanning activity.
- `LOG-025` (ssh_bruteforce, T1110): Sustained PAM SSH auth failure storm against root — *Model said:* This log entry indicates a failed SSH authentication attempt, which is common and not necessarily malicious.
- `LOG-029` (web_recon_scan, T1595): Active web proxy reconnaissance against admin path — *Model said:* The log shows a 403 Forbidden response to a directory traversal attempt, indicating the attempt was blocked.
