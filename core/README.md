# 📚 Core Modules - Easy to Understand Guide

This folder contains the "brain" of the Email Forensics Analyzer.
Each module does ONE job and does it well!

---

## 📁 Files in this Folder

### `utils.py` - Helper Functions ✅ SIMPLIFIED!
**What it does:** Contains simple helper functions everyone needs
- Print colored messages
- Extract email addresses
- Format dates and times
- Work with files

**Why it exists:** Other modules need these basic tools

**Complexity:** ⭐ Very Simple - Start here!

---

### `email_parser.py` - Read Email Files
**What it does:** Reads MBOX files and extracts emails
- Opens MBOX files
- Separates individual emails
- Gets headers, body, attachments
- Handles weird text encodings

**Key function:** `parse_mbox()` - reads the file

**Complexity:** ⭐⭐ Moderate

---

### `header_analyzer.py` - Analyze Email Headers
**What it does:** Looks at email headers for clues
- Extracts From, To, Subject
- Checks SPF, DKIM, DMARC (email authentication)
- Finds IP addresses
- Traces email route

**Key function:** `analyze()` - does all the work

**Complexity:** ⭐⭐ Moderate

---

### `spoofing_detector.py` - Find Fake Emails
**What it does:** Detects if email is fake/spoofed
- Compares From vs Return-Path
- Checks authentication failures
- Looks for phishing keywords
- Finds suspicious domains

**Key function:** `detect_spoofing()` - runs all checks

**Complexity:** ⭐⭐⭐ Complex (but well-commented!)

---

### `relationship_analyzer.py` - Map Connections
**What it does:** Shows who emails who
- Counts emails between people
- Finds top senders
- Maps communication networks

**Key function:** `analyze_relationships()` - builds the map

**Complexity:** ⭐⭐ Moderate

---

### `attachment_extractor.py` - Extract Attachments
**What it does:** Saves email attachments to files
- Extracts all attachments
- Calculates MD5 and SHA-256 hashes
- Flags dangerous file types
- Organizes by email

**Key function:** `extract_from_email()` - saves files

**Complexity:** ⭐⭐ Moderate

---

### `report_generator.py` - Create Reports
**What it does:** Generates analysis reports
- Creates text reports (easy to read)
- Creates JSON reports (for programs)
- Creates CSV reports (for spreadsheets)

**Key function:** `generate_all_reports()` - makes everything

**Complexity:** ⭐⭐⭐ Complex (but organized!)

---

## 🎯 How They Work Together

```
User clicks "Analyze"
        ↓
1. email_parser.py reads the file
        ↓
2. header_analyzer.py checks headers
        ↓
3. spoofing_detector.py looks for threats
        ↓
4. relationship_analyzer.py maps connections
        ↓
5. attachment_extractor.py saves attachments
        ↓
6. report_generator.py makes reports
        ↓
Done!
```

---

## 💡 Learning Tips

**Best order to read:**
1. `utils.py` - Understand helper functions
2. `email_parser.py` - See how emails are loaded
3. `header_analyzer.py` - Learn header analysis
4. `spoofing_detector.py` - Understand threat detection
5. `relationship_analyzer.py` - See pattern analysis
6. `attachment_extractor.py` - File handling
7. `report_generator.py` - Report creation

**Each file has:**
- ✅ Lots of comments explaining what's happening
- ✅ Clear variable names (no shortcuts!)
- ✅ Simple functions that do one thing
- ✅ Examples in comments

---

## 🔍 Code Quality

All code follows these rules:
- **Comments everywhere** - Explains WHAT and WHY
- **Short functions** - Each does one job
- **Clear names** - `emails` not `e`, `sender` not `s`
- **No tricks** - Straightforward Python
- **Examples** - Comments show how to use functions

Perfect for learning! 🎓
