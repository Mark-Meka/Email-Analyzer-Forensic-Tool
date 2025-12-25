# Email Forensics Analyzer

**Simple Digital Forensics Tool for Email Analysis**

Detect spoofed emails, phishing attempts, and analyze email evidence - all built from scratch!

---

## 📖 Additional Guides

- **QUICKSTART.md** - Quick start guide
- **TECHNICAL.md** - ⭐ **Algorithms & Functions Explained!**
- **STRUCTURE.md** - Project organization
- **GUI_GUIDE.md** - How to use the GUI
- **core/README.md** - Core modules guide  
- **cli/README.md** - CLI programs guide

---

## 🚀 Super Simple Start

### The Easiest Way ⭐

**Just double-click:** `START.bat`

Then choose:
- **1** = GUI (easiest!)
- **2** = CLI  
- **3** = Demo

**That's it!** 🎉

---

## 📖 More Details

Want to run directly?

### GUI (Graphical Interface)
```
Double-click: run_gui.bat
```

### CLI (Command Line)
```
Double-click: run_cli.bat
```

### Python Commands
```bash
python start.py    # Menu
python gui/forensic_analyzer_gui.py  # GUI
python cli/forensic_analyzer.py      # CLI
python cli/demo.py  # Demo
```

---

## 📁 Project Structure (Simple & Organized!)

```
Digital Forensic Project/
│
├── 📂 gui/                      # Graphical Interface
│   └── forensic_analyzer_gui.py   # GUI application
│
├── 📂 cli/                      # Command Line Interface
│   ├── forensic_analyzer.py       # CLI application
│   └── demo.py                    # Quick demo script
│
├── 📂 core/                     # Analysis Modules
│   ├── email_parser.py            # Read MBOX files
│   ├── header_analyzer.py         # Analyze headers
│   ├── spoofing_detector.py       # Detect spoofing
│   ├── relationship_analyzer.py   # Map relationships
│   ├── attachment_extractor.py    # Extract attachments
│   ├── report_generator.py        # Generate reports
│   └── utils.py                   # Helper functions
│
├── 📄 sample_emails.mbox        # Test emails
├── 📄 README.md                 # This file
├── 🚀 run_gui.bat               # Start GUI (double-click!)
└── 🚀 run_cli.bat               # Start CLI (double-click!)
```

---

## ✨ Features

✅ **Easy to Use** - GUI with simple buttons  
✅ **Well Organized** - Clear folder structure  
✅ **Well Commented** - Code is easy to understand  
✅ **Detects Spoofing** - Finds fake/phishing emails  
✅ **Email Analysis** - Checks headers and authentication  
✅ **Relationship Mapping** - Shows who emails who  
✅ **Report Generation** - Creates detailed reports  
✅ **No External Tools** - Built from scratch!

---

## 📚 How It Works

### 1. Email Parser
Reads MBOX email files and extracts:
- Headers (From, To, Subject, etc.)
- Email body
- Attachments
- Metadata

### 2. Header Analyzer
Analyzes email headers:
- SPF, DKIM, DMARC authentication
- IP addresses
- Message routing
- Timestamps

### 3. Spoofing Detector
Detects threats using 8 methods:
- Header mismatches
- Authentication failures
- Display name spoofing
- Suspicious domains
- Phishing keywords
- Urgency tactics
- Lookalike domains
- URL mismatches

### 4. Relationship Analyzer
Maps communication:
- Sender/receiver networks
- Email frequency
- Top communicators
- Timeline analysis

### 5. Report Generator
Creates reports in 3 formats:
- **TXT** - Easy to read
- **JSON** - For programs
- **CSV** - For spreadsheets

---

## 🎓 For Students

This code is designed to be **easy to understand**:

✓ **Lots of comments** explaining how things work  
✓ **Clear variable names** like `emails` instead of `e`  
✓ **Simple structure** - each module does one thing  
✓ **No complex tricks** - straightforward Python  

Perfect for learning about:
- Email forensics
- Python programming
- Security analysis
- File parsing

---

## 📊 Risk Levels

The tool assigns risk levels to emails:

- 🟢 **Safe** - No threats (0 points)
- 🟡 **Low** - Minor concerns (1-3 points)
- 🟠 **Medium** - Several red flags (4-7 points)
- 🔴 **High** - Strong indicators (8-12 points)
- 🔴 **Critical** - Definite threat (13+ points)

---

## 💡 Requirements

- Python 3.7 or higher
- No external libraries needed!
- Uses only Python standard library

---

## 📖 Additional Guides

- `GUI_GUIDE.md` - How to use the GUI
- `README.md` - This file
- Code comments - Read the `.py` files!

---

## ⚠️ Educational Use Only

This tool is for **learning** digital forensics:
- Educational projects ✅
- Learning cybersecurity ✅
- Understanding email protocols ✅
- Actual forensic investigations (with permission) ✅

Always get permission before analyzing emails!

---

## 🤝 Support

**Questions?**
1. Read the code comments
2. Check `GUI_GUIDE.md`
3. Try the sample file first

**Found a bug?**
- Check you're using Python 3.7+
- Make sure all files are in the right folders
- Sample file should be in root directory

---

## ✅ What Makes This Project Special

1. **Simple & Clear Code** - Anyone can understand it
2. **Well Organized** - Everything in its place
3. **Two Interfaces** - GUI for easy use, CLI for advanced
4. **Fully Custom** - No pre-built forensic tools
5. **Educational** - Learn how email forensics really works

---

**Built for Digital Forensics Projects** 🔍  
**100% Python Standard Library** 🐍  
**No External Dependencies** ✅  
**Easy to Understand** 📚
