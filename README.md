# OSINT-Master

<center>
<img src="./resources/osint-meme.png?raw=true" style = "width: 673px !important; height: 439px !important;"/>
</center>

## Overview

`osintmaster` is a command-line passive reconnaissance tool written in Python. It can retrieve information based on:

- `Full Name`
- `IP Address`
- `Username`
- `Domain` (including subdomain enumeration and takeover risk checks)

Results are printed to the terminal and can be saved to a file with `-o`.

> WARNING: This tool is for educational and authorized security testing only. Always obtain explicit permission before gathering information about systems or people you do not own. The maintainers are not responsible for misuse.

---

## Table of Contents

1. [Prerequisites](#prerequisites)
2. [Setup](#setup)
3. [Configuration](#configuration)
4. [Usage](#usage)
5. [Ethical and Legal Considerations](#ethical-and-legal-considerations)
6. [Project Requirements](#project-requirements)
7. [Bonus](#bonus)
8. [Submission and Audit](#submission-and-audit)

---

## Prerequisites

- Python 3.10 or higher
- Internet access for API and HTTP lookups
- Optional: `pip` and `venv` for isolated dependencies

## Setup

Clone or navigate to the project directory and install the required package:

```sh
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

The tool currently uses only Python standard library modules. `requirements.txt` is kept for compatibility with the setup workflow and future extensions.

## Configuration

No API keys are required for the core features. The tool uses free public services and local consented data:

- `Wikidata` for public full-name entity enrichment
- `ip-api.com` for IP geolocation and ISP data
- `rdap.org` for IP registration/allocation history
- Optional `AbuseIPDB` API for historical IP abuse reports
- `GitHub`, `GitLab`, and `Reddit` public APIs for username profile metadata
- `crt.sh` for certificate transparency subdomain enumeration
- `HackerTarget` hostsearch for additional passive subdomain enumeration
- Cloudflare DNS-over-HTTPS for A, AAAA, and CNAME records
- DNS resolution and direct HTTP checks for username presence

For authorized full-name contact enrichment, copy `config/authorized_name_records.example.json` to `config/authorized_name_records.json`, add only consented records, and set:

```sh
export OSINTMASTER_NAME_RECORDS=config/authorized_name_records.json
```

The name agent will merge phone numbers, addresses, and social profiles from that local authorized file. Private phone/address scraping is intentionally not performed.

For historical IP abuse reports, create a free AbuseIPDB account, then set:

```sh
export OSINTMASTER_ABUSEIPDB_KEY=your_api_key_here
```

Without this key, the IP agent still returns geolocation, ISP, reverse DNS, and RDAP registration data, and clearly marks abuse history as not configured.

## Usage

Run the tool from the project root:

```sh
python3 osintmaster.py --help
```

### Options

```sh
OPTIONS:
    -n  "Full Name"        Search information by full name
    -i  "IP Address"       Search information by IP address
    -u  "Username"         Search information by username
    -d  "Domain"           Enumerate subdomains and check for takeover risks
    -o  "FileName"         File name to save output
```

### Full Name

```sh
python3 osintmaster.py -n "Jane Doe" -o result1.txt
```

**Output:**

```text
First name: Jane
Last name: Doe
Contact details:
  Phone numbers: None found from public/authorized sources
  Addresses: None found from public/authorized sources
Social profiles:
  None verified automatically
Manual social search leads:
  - LinkedIn: https://www.google.com/search?q=...
  - Facebook: https://www.google.com/search?q=...
Data saved in result1.txt
```

### IP Address

```sh
python3 osintmaster.py -i 8.8.8.8 -o result2.txt
```

**Output:**

```text
IP:           8.8.8.8
ISP:          Google LLC
City:         Mountain View
Country:      United States
ASN:          AS15169
Reverse DNS:  dns.google
RDAP registration:
  Network: GOOGLE
Historical abuse/reputation:
  Set OSINTMASTER_ABUSEIPDB_KEY to enable historical abuse reports.
Data saved in result2.txt
```

### Username

```sh
python3 osintmaster.py -u "johndoe" -o result3.txt
```

**Output:**

```text
Username: johndoe
GitHub:     Found
Twitter/X:  Found
LinkedIn:   Found
Instagram:  Not Found
Facebook:   Found
Detailed public profiles:
  - GitHub: Found
    Bio: ...
    Followers: ...
    Public repos: ...
    Recent activity: ...
Data saved in result3.txt
```

### Domain and Subdomain Enumeration

```sh
python3 osintmaster.py -d "example.com" -o result4.txt
```

**Output:**

```text
Main Domain: example.com

Subdomains found: 3
  - www.example.com (IP: 93.184.216.34)
    SSL Certificate: Valid until 2025-12-01
  - mail.example.com (IP: 93.184.216.35)
    SSL Certificate: Valid until 2025-12-01
  - test.example.com (IP: Not resolved)
    SSL Certificate: Not found
    CNAME: test.example.com.s3.amazonaws.com
    Potential Takeover: Possible dangling AWS S3 resource
    Recommended Action: Remove or update the DNS record

Data saved in result4.txt
```

---

## Ethical and Legal Considerations

- **Get Permission:** Always obtain explicit permission before gathering information about individuals or organizations.
- **Respect Privacy:** Collect only the data necessary for your authorized task and store it securely.
- **Follow Laws:** Adhere to laws such as GDPR, CFAA, and local privacy regulations.
- **Report Responsibly:** If you find a vulnerability like a subdomain takeover, notify the affected party privately.
- **Educational Use Only:** Use this tool and its techniques for learning and improving security, not for stalking, harassment, or unauthorized access.

---

## Bonus

The current implementation is command-line focused. Optional extensions you can add:

- **GUI:** Build a Tkinter or PyQt front-end for non-technical users.
- **PDF Generation:** Convert reports to PDF using `reportlab` or `weasyprint`.
- **JSON Output:** Add a `--json` flag for machine-readable reports.
- **API Key Integration:** Add a `.env` loader for paid directory APIs under the name agent.

## Project Requirements

### Objective:

The goal is to build a multi-functional tool using a programming language of your choice, The tool is capable of retrieving detailed information based on user inputs such as `Full names`, `IP addresses`, `usernames`, and `domains`. This project will enhance your skills in data analysis, ethical considerations, and the use of various cybersecurity tools and APIs.

By completing this project, You will:

- Develop an understanding of OSINT techniques and their applications.
- Gain practical experience in programming, API integration, and data handling.
- Learn to identify and mitigate security risks, including subdomain takeovers.
- Understand the ethical and legal implications of cybersecurity practices.

### Resources

Some useful resources:

- [Open-source intelligence](https://en.wikipedia.org/wiki/Open-source_intelligence)
- [Doxing](https://en.wikipedia.org/wiki/Doxing)
- [OSINT Tools on GitHub](https://github.com/topics/osint-tools)

Before asking for help, ask yourself if you have really thought about all the possibilities.

### Role play

To enhance the learning experience and assess your knowledge, a role play question session will be included as part of this project.
This section will involve answering a series of questions in a simulated real-world scenario where you assume the role of a Cyber Security Expert explaining how to protect information from OSINT techniques to a team or stakeholder.

The goal of the role play question session is to:

- Assess your understanding of OSINT risks and mitigation strategies.
- Test your ability to communicate effectively and explain security measures related to this project.
- Challenge you to think critically about the importance of information security and consider alternative approaches.
- Explain what subdomain takeovers are.

Prepare for a role play question session in the audit.

### Project Requirements

#### Input Handling:

The tool should accept the following inputs: `Full Name`, `IP Address`, `Username`, and `Domain`.

#### Information Retrieval:

- Full Name:
  Parse the input to extract "First Name" and "Last Name".
  Enrich the name using public Wikidata records, manual social search leads, and optional local authorized records for phone numbers, addresses, and social profiles.

- IP Address:
  Retrieve geolocation data, ISP details, RDAP registration/allocation data, and optional historical abuse reports from AbuseIPDB.

- Username:
  Check for the presence of the username on at least five known social networks and public repositories.
  Retrieve public profile information, such as profile bio, activity status, follower count, and repository count where public APIs expose it.

- Domain and Subdomain Enumeration:
  Enumerate subdomains and gather information including IP addresses, SSL certificate details, and potential vulnerabilities.
  Identify potential subdomain takeover risks by analyzing passive enumeration sources, DNS A/AAAA/CNAME records, SSL data, HTTP status, and provider-specific unclaimed-resource evidence.

> You are responsible for choosing the way you want to find the data and for using the APIs. Be aware of the API's `Terms of Use` and `Cost` before use!

#### Output Management:

Store the results in a well-organized file format.

### Usage Examples

#### Command Line Interface:

```sh
$> osintmaster --help

Welcome to osintmaster multi-function Tool

OPTIONS:
    -n  "Full Name"        Search information by full name
    -i  "IP Address"       Search information by IP address
    -u  "Username"         Search information by username
    -d  "Domain"           Enumerate subdomains and check for takeover risks
    -o  "FileName"         File name to save output
```

#### Example Outputs:

```sh
$> osintmaster -n "FNAME LNAME" -o result1.txt
First name: FNAME
Last name: LNAME
Phone numbers: from public or authorized local records when available
Addresses: from public or authorized local records when available
LinkedIn: public/authorized match or manual search lead
Facebook: public/authorized match or manual search lead
Data Saved in result1.txt
```

#### IP Address:

```sh
$> osintmaster -i 8.8.8.8 -o result2.txt
ISP: Google LLC
City: Mountain View
Country: COUNTRY
ASN: 15169
Known Issues: No reported abuse
Data Saved in result2.txt
```

#### Username:

```sh
$> osintmaster -u "@username" -o result3.txt
Facebook: Found
Twitter: Found
LinkedIn: Found
Instagram: Not Found
GitHub: Found
Recent Activity: Active on GitHub, last post 1 days ago
Data Saved in result3.txt
```

#### Domain and Subdomain Enumeration:

```sh
$> osintmaster -d "example.com" -o result4.txt
Main Domain: example.com

Subdomains found: 3
  - www.example.com (IP: 123.123.123.123)
    SSL Certificate: Valid until 2030-03-01
  - mail.example.com (IP: 123.123.123.123)
    SSL Certificate: Valid until 2030-03-01
  - test.example.com (IP: 123.123.123.123)
    SSL Certificate: Not found

Potential Subdomain Takeover Risks:
  - Subdomain: test.example.com
    CNAME record points to a non-existent AWS S3 bucket
    Recommended Action: Remove or update the DNS record to prevent potential misuse

Data saved in result4.txt
```

### Bonus

If you complete the mandatory part successfully, and you still have free time, you can implement anything that you feel deserves to be a bonus, for example:

- User Interface: Develop a graphical user interface (GUI) for better user accessibility.
- PDF Generation: Add a feature to generate your OSINT result as PDF files.

Challenge yourself!

### Documentation

Create a `README.md` file that provides comprehensive documentation for your tool (prerequisites, setup, configuration, usage, ...). This file must be submitted as part of the solution for the project.
Add clear guidelines and warnings about the ethical and legal use of the tool to your documentation.

### Ethical and Legal Considerations

- Get Permission: Always obtain explicit permission before gathering information.
- Respect Privacy: Collect only necessary data and store it securely.
- Follow Laws: Adhere to relevant laws such as GDPR and CFAA.
- Report Responsibly: Privately notify affected parties of any vulnerabilities.
- Educational Use Only: Use this tool and techniques solely for learning and improving security.

> WARNING: This project is for educational purposes only. Ensure all activities comply with legal and ethical standards. The institution is not responsible for misuse of the techniques and tools demonstrated.

### Submission and audit

Upon completing this project, you should submit the following:

- Your documentation in the `README.md` file.
- The Source code of your tool.
- Any required files to run your tool.
