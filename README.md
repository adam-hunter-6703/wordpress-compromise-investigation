# Compromised WordPress | SOC Investigation Lab

## Project Overview

This project documents a SOC-style investigation of a suspected WordPress website compromise using Apache HTTP access logs.

The investigation was completed as part of my hands-on cybersecurity training through MYDFIR, utilizing the Compromised WordPress challenge from Blue Team Labs Online (BTLO).

Using Ubuntu Linux and command-line log analysis techniques, I investigated suspicious authentication attempts, potential WordPress plugin exploitation, malicious file-upload indicators, and possible web-shell activity.

The objective was to reconstruct the suspected attack sequence, identify indicators of compromise (IOCs), and develop recommendations based on the available forensic evidence.

---

## Investigation Objectives

- Analyze Apache HTTP access logs for suspicious activity.
- Identify potentially malicious source IP addresses.
- Investigate repeated WordPress authentication attempts.
- Examine suspicious HTTP methods and response codes.
- Identify potential exploitation of WordPress plugins.
- Investigate possible malicious file uploads.
- Identify indicators of web-shell activity.
- Reconstruct the suspected attack timeline.
- Document findings and recommend security improvements.

---

## Tools and Technologies

| Tool | Purpose |
|------|---------|
| Ubuntu Linux | Investigation environment |
| Apache Access Logs | Primary forensic evidence |
| grep | Filter suspicious HTTP requests |
| awk | Extract relevant log fields |
| sort | Organize investigation data |
| uniq | Count repeated activity |
| Linux Terminal | Command-line log analysis |
| Blue Team Labs Online | Investigation scenario |

---

# Investigation Process

## 1. Initial Log Analysis

The investigation began by reviewing Apache HTTP access logs to understand their structure and identify patterns in web traffic.

The logs contained information including:

- Source IP addresses
- Request timestamps
- HTTP methods
- Requested URLs
- HTTP response codes
- User-agent information

### Linux Command

```bash
head -n 10 ~/wordpress-investigation/access.log
```

This command displayed the initial log entries and helped establish the format of the evidence.

### Identifying Active Source IP Addresses

```bash
awk '{print $1}' ~/wordpress-investigation/access.log | sort | uniq -c | sort -nr | head -20
```

This command counted requests from each source IP address.

### Findings

Several IP addresses generated significant numbers of requests.

Notable examples included:

| Source IP | Total Requests |
|-----------|---------------:|
| 172.21.0.1 | 1,035 |
| 119.241.22.121 | 249 |
| 168.22.54.119 | 168 |
| 116.23.212.69 | 141 |



![Source IP Analysis](https://github.com/user-attachments/assets/7ad37540-35f5-4651-82e7-9aa009d7383f)


High request volume alone was not considered proof of malicious activity.

Additional investigation was required to determine what resources these IP addresses accessed.

---

## 2. Suspicious Authentication Activity

The next phase focused on identifying repeated authentication attempts targeting the WordPress login page.

### Linux Command

```bash
grep 'POST /wp-login.php' ~/wordpress-investigation/access.log | awk '{print $1}' | sort | uniq -c | sort -nr
```

This command identified source IP addresses responsible for WordPress login POST requests.

### Findings

| Source IP | Login POST Requests |
|-----------|--------------------:|
| 168.22.54.119 | 41 |
| 110.29.54.120 | 32 |
| 119.241.22.121 | 21 |
| 197.23.128.35 | 9 |
| 197.13.28.35 | 8 |
| 172.21.0.1 | 3 |

The results identified several IP addresses displaying repeated authentication activity.

### HTTP Response Analysis

The following command examined response codes associated with IP address 168.22.54.119:

```bash
grep '^168\.22\.54\.119 ' ~/wordpress-investigation/access.log | grep 'POST /wp-login.php' | awk '{print $9}' | sort | uniq -c
```

### Results

| HTTP Status | Count |
|-------------|------:|
| 200 | 5 |
| 302 | 2 |
| 403 | 34 |


![Authentication Analysis](https://github.com/user-attachments/assets/6550fab0-0e01-4e85-af97-30e8b1f6d726)



The large number of HTTP 403 responses suggested repeated blocked requests.

An additional review identified a request containing a SQLmap user-agent.

This provided evidence of automated security testing or potentially malicious scanning activity.

However, HTTP 200 and 302 responses alone did not confirm successful authentication.

### Additional Investigation

IP address 110.29.54.120 generated:

- 4 HTTP 200 responses
- 28 HTTP 403 responses

These findings were consistent with possible brute-force or automated authentication attempts.

No confirmed successful administrative access was established for these two IP addresses.

---

## 3. WordPress Administrative Activity

I investigated requests targeting WordPress administrative resources.

### Linux Command

```bash
awk '$0 ~ /\/wp-admin\// && $9 == 200 {print $1}' ~/wordpress-investigation/access.log | sort | uniq -c | sort -nr
```

This command identified source IP addresses receiving HTTP 200 responses from requests containing `/wp-admin/`.

### Findings

| Source IP | HTTP 200 Responses |
|-----------|-------------------:|
| 172.21.0.1 | 757 |
| 197.13.28.35 | 8 |
| 197.23.128.35 | 6 |
| 172.21.0.3 | 1 |
| 119.241.22.121 | 1 |

IP address 119.241.22.121 was selected for additional investigation because of its earlier authentication activity and interactions with WordPress administrative resources.

---

## 4. Investigation of the Simple File List Plugin

Further analysis identified suspicious requests involving the WordPress Simple File List plugin.

### Source IP

119.241.22.121

### Linux Command

```bash
grep '^119\.241\.22\.121 ' ~/wordpress-investigation/access.log | grep 'simple-file-list' | awk '{print $4, $6, $7, $9}'
```

### Findings

On January 14, 2021, at 06:26:53 UTC, the following requests were observed:

| HTTP Method | Requested Resource | Status |
|-------------|-------------------|--------|
| POST | ee-upload-engine.php | 200 |
| GET | fr34k.png | 200 |
| POST | ee-file-engine.php | 200 |


![Plugin Activity](https://github.com/user-attachments/assets/82a93c24-e05f-4c1b-8f33-f5054813eeae)



These requests involved the Simple File List plugin's upload and file-management functionality.

The successful retrieval of fr34k.png shortly after an upload-handler request suggested possible file-upload activity.

However, the available access logs did not directly establish the contents of the uploaded file.

### Assessment

The observed sequence was consistent with a potential attempt to exploit file-upload functionality.

Further investigation focused on identifying additional activity associated with the suspicious filename.

---

## 5. Suspicious File Investigation

The investigation continued by searching for requests involving the filename fr34k.

### Linux Command

```bash
grep -i 'fr34k' ~/wordpress-investigation/access.log | awk '{print $1, $4, $6, $7, $9}'
```

### Findings

Two suspicious filenames were identified:

- fr34k.png
- fr34k.php

The logs revealed activity associated with two source IP addresses.

### IP Address: 119.241.22.121

At 06:26:53 UTC, this IP successfully requested:

`/wp-content/uploads/simple-file-list/fr34k.png`

HTTP Response: 200

### IP Address: 103.69.55.212

Beginning at 06:27:04 UTC, this IP accessed:

`/wp-content/uploads/simple-file-list/fr34k.php`

Multiple GET and POST requests targeted the PHP file.

These requests occurred shortly after the suspected file-upload activity.


![Suspicious File Analysis](https://github.com/user-attachments/assets/2928d218-3aed-4806-b1f1-ba7b4f2f7917)



### Assessment

The appearance of a PHP file within the WordPress uploads directory was particularly suspicious.

The sequence was consistent with possible malicious file manipulation followed by attempted server-side script execution.

Additional forensic evidence would be required to confirm whether the PHP file contained malicious code.

---

## 6. Potential Web-Shell Activity

The next phase focused on examining requests to the suspicious PHP file.

### Linux Command

```bash
grep 'fr34k.php' ~/wordpress-investigation/access.log | awk '{print $1, $4, $6, $7, $9}'
```

### Findings

Source IP: 103.69.55.212

Target:

`/wp-content/uploads/simple-file-list/fr34k.php`

The logs showed:

- Repeated GET requests to the PHP file.
- Nine POST requests targeting the PHP file.
- Multiple HTTP 200 responses.
- A final HTTP 404 response.

### Counting POST Requests

```bash
grep 'fr34k.php' ~/wordpress-investigation/access.log | grep -c '"POST '
```

### Result

9 POST requests.


![Potential Web Shell Activity](https://github.com/user-attachments/assets/9c0a339f-1aca-458a-a535-3d52407d46cb)


### Assessment

The repeated GET and POST requests targeting a suspicious PHP file were consistent with possible web-shell interaction.

The HTTP 200 responses indicated that the requests received successful HTTP responses.

However, Apache access logs alone could not confirm that operating-system commands were executed.

At 06:30:05 UTC, the final observed request returned HTTP 404.

This indicated that the requested resource was no longer available at that location at the time of the request.

The reason for this change could not be determined from the available evidence.

---

# Investigation Timeline

All timestamps are from January 14, 2021 (UTC).

| Time | Source IP | Activity |
|------|-----------|----------|
| 05:58:45–05:58:51 | 119.241.22.121 | Repeated WordPress login requests |
| 06:01:41 | 119.241.22.121 | Request containing WPScan user-agent |
| 06:21:08 | 103.69.55.212 | Request involving fr34k.png returned HTTP 404 |
| 06:26:53 | 119.241.22.121 | POST request to Simple File List upload handler |
| 06:26:53 | 119.241.22.121 | GET request for fr34k.png returned HTTP 200 |
| 06:26:53 | 119.241.22.121 | POST request to Simple File List file handler |
| 06:27:04 | 103.69.55.212 | First observed request to fr34k.php |
| 06:27–06:30 | 103.69.55.212 | Repeated GET and POST requests to fr34k.php |
| 06:30:05 | 103.69.55.212 | Request to fr34k.php returned HTTP 404 |

### Timeline Assessment

The sequence suggests a possible progression from reconnaissance and authentication attempts to file-upload exploitation and potential web-shell interaction.

The evidence supports a suspected attack chain, but does not independently confirm the full extent of the compromise.

---

# Indicators of Compromise (IOCs)

The following indicators were identified during the investigation.

These are investigation indicators and should not all be treated as independently confirmed malicious artifacts.

## Suspicious IP Addresses

| IP Address | Observed Activity |
|------------|------------------|
| 119.241.22.121 | Suspicious login activity and Simple File List interactions |
| 103.69.55.212 | Repeated requests to suspected web shell |
| 168.22.54.119 | Repeated login attempts and SQLmap user-agent |
| 110.29.54.120 | Repeated authentication requests |

## Suspicious Files

- fr34k.png
- fr34k.php

## Relevant WordPress Paths

- /wp-login.php
- /wp-admin/
- /wp-content/plugins/simple-file-list/ee-upload-engine.php
- /wp-content/plugins/simple-file-list/ee-file-engine.php
- /wp-content/uploads/simple-file-list/fr34k.png
- /wp-content/uploads/simple-file-list/fr34k.php

---

# Investigation Summary

Analysis of Apache HTTP access logs revealed suspicious activity targeting a WordPress website.

Multiple source IP addresses generated repeated authentication requests, including numerous HTTP 403 responses.

Additional requests contained user-agent information associated with automated vulnerability-scanning tools.

Further investigation identified suspicious interactions with the Simple File List WordPress plugin.

A source IP submitted requests to the plugin's file-upload and file-management handlers, followed by successful retrieval of fr34k.png.

Shortly afterward, another source IP repeatedly accessed fr34k.php and submitted nine POST requests to the file.

The sequence was consistent with potential file-upload exploitation followed by possible web-shell activity.

Although the evidence strongly suggested malicious behavior, successful remote code execution could not be independently confirmed from the available Apache logs.

---

# Security Recommendations

## 1. Update WordPress Components

Maintain supported and patched versions of WordPress, installed plugins, and themes.

Remove unnecessary or abandoned plugins.

## 2. Secure File Uploads

Implement strict upload validation.

Restrict allowed file types and prevent PHP execution within public uploads directories.

## 3. Strengthen Authentication Security

Implement multifactor authentication for administrative accounts.

Apply rate limiting and monitor repeated login failures.

## 4. Improve Security Monitoring

Monitor for:

- Repeated WordPress authentication attempts.
- Suspicious PHP requests within uploads directories.
- Unexpected file-upload activity.
- Requests associated with vulnerability scanners.
- Unusual HTTP response patterns.

## 5. Investigate Suspicious Files

Preserve and analyze suspicious files before removal when conducting an authorized incident response investigation.

Determine whether uploaded PHP files contain malicious functionality.

## 6. Expand Forensic Analysis

Review additional evidence sources, including:

- Server error logs.
- WordPress application records.
- File-system activity.
- Authentication logs.
- Relevant host security telemetry.

These additional sources may help establish whether unauthorized code execution occurred.

---

# Lessons Learned

This investigation helped strengthen my practical SOC analyst skills in several areas.

### Linux Log Analysis

Developed experience using Linux command-line utilities to filter and analyze Apache HTTP access logs.

### Evidence Correlation

Learned to connect related events across different source IP addresses, timestamps, HTTP methods, and requested resources.

### Threat Investigation

Practiced distinguishing suspicious authentication activity, vulnerability scanning, and potential exploitation indicators.

### Incident Timeline Reconstruction

Used timestamps and HTTP request sequences to reconstruct the suspected progression of an attack.

### Analytical Reasoning

Reinforced the importance of distinguishing confirmed evidence from suspected malicious activity.

An HTTP 200 response alone does not prove successful authentication, malicious file execution, or complete system compromise.

### Incident Documentation

Practiced documenting findings, identifying indicators of compromise, and developing security recommendations based on observed evidence.

---

# Conclusion

This lab provided practical experience investigating a suspected WordPress compromise through Apache access-log analysis.

The investigation identified suspicious authentication patterns, possible exploitation of WordPress plugin functionality, and repeated interactions with a potentially malicious PHP file.

The evidence was consistent with a possible web-shell deployment and interaction sequence.

The investigation also highlighted the limitations of relying on a single log source to establish attacker actions.

Overall, this project strengthened my Linux investigation, web application security, threat detection, and SOC reporting skills.

---

# Lab Information

**Lab:** Compromised WordPress  
**Platform:** Blue Team Labs Online  
**Training:** MYDFIR SOC Analyst Training  
**Analyst:** Adam Hunter  
**Environment:** Ubuntu Linux  
**Investigation Method:** Apache HTTP Access Log Analysis  

This project was conducted in an authorized cybersecurity training environment using provided investigation evidence.

All findings are based on the observed log activity and are presented for educational and professional portfolio purposes.
