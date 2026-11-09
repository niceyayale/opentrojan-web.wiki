# OpenTrojan - Security Scanner FAQ

Find answers to common questions about OpenTrojan, its scanning capabilities, and how to use it for system security checks. This FAQ covers detection methods, usage commands, and the project's licensing.

## How does OpenTrojan detect Trojan horses?

OpenTrojan uses signature-based detection to identify known Trojan binaries and behavioral analysis to flag suspicious processes. It compares file hashes against a regularly updated database of Trojan samples. Suspicious network connections initiated by unknown processes are also logged for review.

## Can OpenTrojan scan for all types of malware?

OpenTrojan covers common malware families including worms, ransomware, spyware, and adware. Its detection engine uses heuristic rules to identify polymorphic variants. The scanner supports both on-demand scans and real-time file monitoring.

## Does OpenTrojan support online virus scanning?

OpenTrojan provides a command-line interface that can upload file hashes to a remote threat intelligence API for verification. The local scanner handles the primary analysis, while the online lookup adds reputation data. This hybrid approach helps confirm whether a file is known to the broader security community.

## What does the OpenTrojan security scanner check for?

The scanner checks running processes, startup entries, scheduled tasks, and browser extensions. It also examines system registry keys and common persistence mechanisms. The scan report categorizes findings by severity level.

## How accurate is OpenTrojan's malware detection?

Detection accuracy depends on the freshness of the signature database and the heuristic rules in use. OpenTrojan supports manual signature updates via its configuration file. False positives can be reduced by adding specific file paths to the exclusion list.

## How do I run a full system security check with OpenTrojan?

Run the `opentrojan scan --full` command from the terminal to initiate a comprehensive system check. The tool will iterate through the filesystem, registry, and process list. Results are output in a structured log format for easy parsing.

## Is OpenTrojan an open source antivirus?

Yes, OpenTrojan is released under the MIT license. The source code is available on the official repository, allowing users to audit the scanning logic. It is listed as a [安全工具](/wiki/security-tools) on the wiki.

## What threat categories does OpenTrojan cover?

OpenTrojan covers Trojans, backdoors, rootkits, and keyloggers. It also detects potentially unwanted programs (PUPs) and suspicious scripts. The threat database is updated to include newly disclosed vulnerabilities.