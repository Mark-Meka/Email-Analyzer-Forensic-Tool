# 📘 Technical Documentation - Functions & Algorithms

## Complete Guide to Email Forensics Analyzer

This document explains **HOW** the analysis works, **WHAT** each function does, and **WHY** we use these algorithms.

---

## 📋 Table of Contents

1. [Email Parsing Algorithm](#email-parsing-algorithm)
2. [Header Analysis Functions](#header-analysis-functions)
3. [Spoofing Detection Algorithms](#spoofing-detection-algorithms)
4. [Relationship Analysis](#relationship-analysis)
5. [Attachment Processing](#attachment-processing)
6. [Report Generation](#report-generation)

---

## 1. Email Parsing Algorithm

### Overview
Converts MBOX files into structured data we can analyze.

### Main Function: `parse_mbox()`
**Location:** `core/email_parser.py`

**Purpose:** Read MBOX file and extract all emails

**Algorithm:**
```
1. Open MBOX file
2. For each message in file:
   a. Extract headers (From, To, Subject, etc.)
   b. Decode encoded headers (Base64, Quoted-Printable)
   c. Extract email body (plain text and HTML)
   d. Find and extract attachments
   e. Store in structured dictionary
3. Return list of all emails
```

**Code Flow:**
```python
def parse_mbox(self):
    # Step 1: Open MBOX using Python's mailbox library
    mbox = mailbox.mbox(self.mbox_path)
    
    # Step 2: Process each message
    for message in mbox:
        email_data = {
            'headers': {},      # All email headers
            'body': '',         # Plain text body
            'body_html': '',    # HTML body
            'attachments': []   # List of attachments
        }
        
        # Step 3: Extract headers
        for header_name in message.keys():
            value = message.get(header_name)
            email_data['headers'][header_name] = decode_header(value)
        
        # Step 4: Extract body and attachments
        if message.is_multipart():
            # Email has multiple parts (text + attachments)
            for part in message.walk():
                process_email_part(part, email_data)
        else:
            # Simple email with just text
            email_data['body'] = get_email_body(message)
    
    return emails
```

**Key Functions:**

#### `_decode_header(header_value)`
**Purpose:** Decode encoded email headers

**Algorithm:**
```
1. Check if header is encoded (=?charset?encoding?data?=)
2. Split into parts
3. Decode each part using specified charset
4. Join parts together
5. Return decoded string
```

**Example:**
- Input: `=?UTF-8?B?SGVsbG8gV29ybGQ=?=`
- Output: `Hello World`

#### `_get_email_body(part)`
**Purpose:** Extract and decode email body text

**Algorithm:**
```
1. Get payload from email part
2. Detect character encoding (UTF-8, ISO-8859-1, etc.)
3. Decode bytes to text using detected encoding
4. Handle encoding errors gracefully
5. Return decoded text
```

---

## 2. Header Analysis Functions

### Main Function: `analyze()`
**Location:** `core/header_analyzer.py`

**Purpose:** Extract forensic information from email headers

**Algorithm:**
```
1. Extract basic info (From, To, Subject, Date)
2. Analyze authentication headers (SPF, DKIM, DMARC)
3. Extract IP addresses from Received headers
4. Trace message route through servers
5. Parse timestamps
6. Return comprehensive analysis
```

**Code Flow:**
```python
def analyze(self):
    results = {
        'basic_info': extract_basic_info(),
        'authentication': check_authentication(),
        'ip_addresses': find_ip_addresses(),
        'message_route': trace_route(),
        'timestamps': parse_dates()
    }
    return results
```

### Key Functions:

#### `_analyze_authentication()`
**Purpose:** Check email authentication mechanisms

**Algorithm - SPF (Sender Policy Framework):**
```
1. Look for "Received-SPF" or "Authentication-Results" header
2. Check if value contains "pass", "fail", or "softfail"
3. SPF Pass = Sender server is authorized
4. SPF Fail = Sender server is NOT authorized (suspicious!)
```

**Algorithm - DKIM (DomainKeys Identified Mail):**
```
1. Look for "DKIM-Signature" or "Authentication-Results" header
2. Check if signature verification passed
3. DKIM Pass = Email not modified in transit
4. DKIM Fail = Email was altered (suspicious!)
```

**Algorithm - DMARC (Domain-based Message Authentication):**
```
1. Look for DMARC results in "Authentication-Results" header
2. Combines SPF and DKIM checks
3. DMARC Pass = Email is legitimate
4. DMARC Fail = Email failed authentication (suspicious!)
```

**Code Example:**
```python
def _analyze_authentication(self):
    auth_header = self.headers.get('Authentication-Results', '')
    
    # Parse SPF
    if 'spf=' in auth_header.lower():
        spf_result = extract_between('spf=', ' ', auth_header)
        if spf_result == 'pass':
            # Legitimate sender
        elif spf_result == 'fail':
            # SUSPICIOUS! Unauthorized sender
```

#### `_extract_ip_addresses()`
**Purpose:** Find all IP addresses in email headers

**Algorithm:**
```
1. Get all "Received" headers (shows email route)
2. Use regex pattern to find IPv4 addresses: \d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}
3. Extract unique IP addresses
4. Return list of IPs (can be traced to geographic locations)
```

**Regex Pattern Explained:**
- `\d{1,3}` = 1 to 3 digits
- `\.` = literal dot
- Repeated 4 times = 4 groups of 1-3 digits separated by dots
- Example match: `192.168.1.1`, `8.8.8.8`

---

## 3. Spoofing Detection Algorithms

### Main Function: `detect_spoofing()`
**Location:** `core/spoofing_detector.py`

**Purpose:** Detect if email is fake/spoofed using 8 different methods

**Overall Algorithm:**
```
1. Run 8 detection methods
2. Each method adds to suspicion score
3. Calculate risk level based on total score
4. Return all detected indicators
```

**Risk Scoring System:**
```
Score 0:      Safe       - No issues
Score 1-3:    Low        - Minor concerns
Score 4-7:    Medium     - Several red flags
Score 8-12:   High       - Strong indicators of spoofing
Score 13+:    Critical   - Almost certainly fake
```

### Detection Method 1: Header Mismatch

**Function:** `_check_from_return_path_mismatch()`

**Algorithm:**
```
1. Extract "From" email domain
2. Extract "Return-Path" email domain
3. Compare domains
4. If different → +3 to suspicion score
```

**Why This Works:**
- "From" = What user sees
- "Return-Path" = Where bounces go (real sender)
- If different → Sender is hiding something!

**Example of Spoofed Email:**
```
From: ceo@company.com          ← What user sees
Return-Path: hacker@evil.com   ← Real sender
                                 ↑ MISMATCH! +3 points
```

### Detection Method 2: Authentication Failures

**Function:** `_check_authentication_failures()`

**Algorithm:**
```
1. Check SPF result
   - If "fail" or "softfail" → +4 points
2. Check DKIM result
   - If "fail" → +3 points
3. Check DMARC result
   - If "fail" → +3 points
```

**Why This Works:**
- Authentication failures mean:
  - Email came from unauthorized server (SPF fail)
  - Email was modified in transit (DKIM fail)
  - Overall authentication failed (DMARC fail)

### Detection Method 3: Display Name Spoofing

**Function:** `_check_display_name_spoofing()`

**Algorithm:**
```
1. Parse From header: "Display Name <email@domain.com>"
2. Extract display name part
3. Check if display name contains @ symbol
4. Check if display name email ≠ actual email
5. If mismatch → +4 points
```

**Example:**
```
From: "ceo@company.com" <hacker@evil.com>
       ↑ Display name     ↑ Real email
       
User sees: ceo@company.com
Reality: hacker@evil.com
         ↑ SPOOFED! +4 points
```

### Detection Method 4: Suspicious Domains

**Function:** `_check_suspicious_domains()`

**Algorithm:**
```
1. Extract sender domain
2. Check against suspicious patterns:
   - Free TLDs (.tk, .ml, .ga, .cf, .gq)
   - Many numbers in domain (123456.com)
   - Multiple consecutive dashes (my--domain.com)
3. If match → +2 points
```

**Why This Works:**
- Free TLDs are often used for spam
- Unusual patterns indicate disposable/temporary domains
- Legitimate businesses use professional domains

**Regex Patterns:**
```python
patterns = [
    r'\.tk$',      # Free TLD
    r'\d{5,}',     # 5+ consecutive digits
    r'-{2,}'       # 2+ consecutive dashes
]
```

### Detection Method 5: Phishing Keywords

**Function:** `_check_phishing_keywords()`

**Algorithm:**
```
1. Convert subject and body to lowercase
2. Search for known phishing phrases
3. For each keyword found → +2 points
```

**Common Phishing Keywords:**
```python
keywords = [
    'verify your account',
    'confirm your identity',
    'suspended account',
    'unusual activity',
    'click here immediately',
    'update your information',
    'claim your prize',
    'you have won',
    'urgent action required',
    'account will be closed'
]
```

**Why This Works:**
- Phishers use urgency and fear
- Legitimate companies rarely demand immediate action
- These phrases are statistically common in phishing

### Detection Method 6: Urgency Tactics

**Function:** `_check_urgent_language()`

**Algorithm:**
```
1. Search email for urgency patterns
2. Use regex to find time pressure phrases
3. For each match → +1 point
```

**Urgency Patterns:**
```python
patterns = [
    r'urgent',
    r'immediate',
    r'act now',
    r'within \d+ hours',
    r'expires (today|tonight|soon)',
    r'last chance',
    r'limited time'
]
```

**Why This Works:**
- Creates panic → poor decisions
- Legitimate emails give reasonable time
- Urgency is a manipulation tactic

### Detection Method 7: Lookalike Domains

**Function:** `_check_lookalike_domains()`

**Algorithm:**
```
1. Get sender domain
2. Compare against known legitimate domains (Google, Microsoft, PayPal, etc.)
3. Check for similar but not exact matches:
   - paypa1.com (number 1 instead of letter l)
   - g00gle.com (zeros instead of O's)
   - micros0ft.com (zero instead of O)
4. If lookalike found → +5 points
```

**Homograph Attack Detection:**
```python
# Check if sender domain contains legitimate domain
# but is not exactly the legitimate domain
if 'paypal' in sender_domain and sender_domain != 'paypal.com':
    # Possible lookalike!
    # Examples: paypal-secure.com, paypal.verify.com
```

**Why This Works:**
- Users quickly scan emails
- "paypa1.com" looks like "paypal.com" at quick glance
- Common technique for credential theft

### Detection Method 8: URL Mismatches

**Function:** `_check_mismatched_urls()`

**Algorithm:**
```
1. Find all links in email body
2. Compare link display text with actual URL
3. Look for patterns like: [Click here: paypal.com](http://evil.com)
4. For each mismatch → +2 points
```

**Example:**
```
Display text: "Visit paypal.com"
Real link: http://phishing-site.com/fake-paypal
           ↑ MISMATCH! Dangerous!
```

---

## 4. Relationship Analysis

### Main Function: `analyze_relationships()`
**Location:** `core/relationship_analyzer.py`

**Purpose:** Map communication patterns between people

**Algorithm:**
```
1. For each email:
   a. Extract sender
   b. Extract all recipients
   c. Count: sender → recipient
2. Build relationship graph
3. Find top communicators
4. Detect unusual patterns
```

**Data Structure:**
```python
relationships = {
    'john@example.com': {
        'mary@company.com': 5,    # John sent Mary 5 emails
        'bob@work.com': 3          # John sent Bob 3 emails
    },
    'mary@company.com': {
        'john@example.com': 2      # Mary sent John 2 emails
    }
}
```

**Key Functions:**

#### `_get_top_senders(n=10)`
**Algorithm:**
```
1. Count total emails sent by each person
2. Sort by count (highest first)
3. Return top N senders
```

#### `_get_most_active_pairs(n=10)`
**Algorithm:**
```
1. For each sender-receiver pair, count emails
2. Sort pairs by email count
3. Return top N most active pairs
```

**Use Cases:**
- Identify key people in investigation
- Find unusual communication patterns
- Build social network graph
- Detect coordinated activity

---

## 5. Attachment Processing

### Main Function: `extract_from_email()`
**Location:** `core/attachment_extractor.py`

**Purpose:** Save attachments and calculate forensic hashes

**Algorithm:**
```
1. For each attachment in email:
   a. Sanitize filename (remove dangerous characters)
   b. Save to disk
   c. Calculate MD5 hash
   d. Calculate SHA-256 hash
   e. Check if file type is dangerous
   f. Store metadata
2. Return list of extracted attachments
```

**Hash Calculation Algorithm:**
```python
def calculate_hash(file_path, algorithm='sha256'):
    # Step 1: Create hasher
    if algorithm == 'md5':
        hasher = hashlib.md5()
    else:
        hasher = hashlib.sha256()
    
    # Step 2: Read file in chunks (4KB at a time)
    with open(file_path, 'rb') as f:
        while True:
            chunk = f.read(4096)
            if not chunk:
                break
            hasher.update(chunk)
    
    # Step 3: Return hex digest
    return hasher.hexdigest()
```

**Why Calculate Hashes:**
- **Uniqueness:** Same file = same hash, different file = different hash
- **Integrity:** Verify file wasn't modified
- **Identification:** Compare against known malware databases
- **Evidence:** Cryptographic proof of file content

**MD5 vs SHA-256:**
- **MD5:** Faster, 128-bit (32 hex characters)
- **SHA-256:** More secure, 256-bit (64 hex characters)
- We use both for compatibility

**Dangerous File Detection:**
```python
dangerous_extensions = [
    'exe',  # Executable programs
    'bat',  # Batch scripts
    'vbs',  # Visual Basic scripts
    'js',   # JavaScript
    'jar',  # Java archives
    'scr',  # Screen savers (can hide malware)
]

if file_extension in dangerous_extensions:
    # Flag as suspicious!
```

---

## 6. Report Generation

### Main Function: `generate_all_reports()`
**Location:** `core/report_generator.py`

**Purpose:** Create comprehensive forensic reports

**Algorithm:**
```
1. Collect all analysis data
2. Generate text report (human-readable)
3. Generate JSON report (machine-readable)
4. Generate CSV report (spreadsheet)
5. Save to timestamped files
6. Return paths to generated reports
```

**Text Report Structure:**
```
1. Executive Summary
   - Total emails analyzed
   - Overall risk level
   - Key statistics

2. Email Details
   - From, To, Subject
   - Date and Message-ID
   - Return-Path

3. Header Analysis
   - Authentication results
   - IP addresses
   - Message route

4. Spoofing Analysis
   - Risk level
   - All detected indicators
   - Severity ratings

5. Attachment Analysis
   - File list with hashes
   - Suspicious file flags

6. Relationship Analysis
   - Top communicators
   - Most active pairs

7. Recommendations
   - Action items based on findings
```

---

## 🔬 Complete Analysis Flow

### When User Clicks "Analyze"

```
START
  ↓
1. EMAIL PARSING
   Input: MBOX file
   Algorithm: parse_mbox()
   Output: List of email dictionaries
  ↓
2. HEADER ANALYSIS (for each email)
   Input: Email headers
   Algorithm: analyze()
   Output: Authentication status, IPs, routes
  ↓
3. SPOOFING DETECTION (for each email)
   Input: Email data + header analysis
   Algorithm: detect_spoofing() using 8 methods
   Output: Risk score + indicators
  ↓
4. RELATIONSHIP ANALYSIS (all emails)
   Input: List of all emails
   Algorithm: analyze_relationships()
   Output: Communication graph
  ↓
5. ATTACHMENT EXTRACTION (if any)
   Input: Email attachments
   Algorithm: extract_from_email()
   Output: Files + hashes
  ↓
6. REPORT GENERATION
   Input: All analysis results
   Algorithm: generate_all_reports()
   Output: TXT, JSON, CSV files
  ↓
END
```

---

## 📊 Performance Characteristics

### Time Complexity

| Function | Complexity | Notes |
|----------|-----------|-------|
| `parse_mbox()` | O(n * m) | n = emails, m = avg email size |
| `analyze()` | O(h) | h = number of headers |
| `detect_spoofing()` | O(b) | b = body length (text search) |
| `analyze_relationships()` | O(n²) | Worst case for all-to-all communication |
| `extract_from_email()` | O(a * s) | a = attachments, s = avg file size |

### Space Complexity

- Email storage: O(n * m) - all emails in memory
- Relationship graph: O(p²) - p = unique participants
- Reports: O(n) - proportional to number of emails

---

## 🎓 Key Forensic Concepts

### 1. Email Authentication
**SPF + DKIM + DMARC = Trinity of Email Security**
- All three must pass for legitimate email
- Any failure is suspicious

### 2. Header Analysis
**Headers show the truth**
- User sees "From" but truth is in Return-Path
- Received headers show actual route
- Authentication-Results show verifications

### 3. Pattern Recognition
**Phishers use recognizable patterns**
- Urgency + fear = psychological manipulation
- Lookalike domains prey on quick scanning
- Keyword analysis catches common phrases

### 4. Hash Functions
**Cryptographic fingerprints**
- MD5/SHA-256 create unique file identifiers
- Same data = same hash (deterministic)
- Different data = different hash (collision-resistant)

### 5. Risk Scoring
**Quantified threat assessment**
- Multiple weak indicators = stronger suspicion
- Weighted scores based on severity
- Objective measurement of risk

---

## 💡 Why These Algorithms Work

1. **Multi-layered Detection**
   - Single check can be fooled
   - 8 different methods catch different techniques
   - Combined scoring gives accurate assessment

2. **Based on Real Phishing Tactics**
   - Algorithms target known attack methods
   - Keywords from actual phishing campaigns
   - Patterns observed in real-world spoofing

3. **Forensically Sound**
   - Preserves evidence (hashes)
   - Traceable analysis (reports)
   - Reproducible results

4. **Educational Value**
   - Clear, understandable logic
   - Well-documented code
   - Real-world applicable

---

## 📚 Further Reading

- **RFC 5322:** Internet Message Format
- **RFC 7208:** Sender Policy Framework (SPF)
- **RFC 6376:** DomainKeys Identified Mail (DKIM)
- **RFC 7489:** Domain-based Message Authentication (DMARC)

---

**This tool demonstrates practical application of:**
- Computer forensics principles
- Pattern matching algorithms
- Data structure design
- Security analysis techniques
- Report generation

**Built from scratch for educational purposes!** 🎓
