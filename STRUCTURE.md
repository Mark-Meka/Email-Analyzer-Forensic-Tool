# 📁 Project Structure Guide

## Easy to Understand Organization!

The project is now organized into 3 simple folders:

---

## 📂 Folders

### 1. `gui/` - Graphical Interface
**What's inside:**
- `forensic_analyzer_gui.py` - The GUI application

**How to use:**
- Double-click: `run_gui.bat` (Windows)
- Or run: `python gui/forensic_analyzer_gui.py`

**Best for:** Beginners, quick analysis, demos

---

### 2. `cli/` - Command Line Interface  
**What's inside:**
- `forensic_analyzer.py` - CLI application
- `demo.py` - Quick demo script

**How to use:**
- Double-click: `run_cli.bat` (Windows)
- Or run: `python cli/forensic_analyzer.py`

**Best for:** Advanced users, automation, scripting

---

### 3. `core/` - Analysis Modules
**What's inside (the smart parts!):**
- `email_parser.py` - Reads MBOX files
- `header_analyzer.py` - Analyzes email headers
- `spoofing_detector.py` - Detects spoofing/phishing
- `relationship_analyzer.py` - Maps who emails who
- `attachment_extractor.py` - Extracts attachments
- `report_generator.py` - Creates reports
- `utils.py` - Helper functions

**Used by:** Both GUI and CLI applications

---

## 🚀 Quick Start Files (in root folder)

- `run_gui.bat` - Start GUI (easiest!)
- `run_cli.bat` - Start CLI
- `sample_emails.mbox` - Test email file
- `README.md` - Main documentation

---

## 🎯 How They Work Together

```
┌─────────────────────────────────────┐
│  User Double-Clicks run_gui.bat     │
└──────────────┬──────────────────────┘
               │
               ↓
┌─────────────────────────────────────┐
│  gui/forensic_analyzer_gui.py       │
│  (Shows buttons and windows)        │
└──────────────┬──────────────────────┘
               │
               ↓ (imports from)
┌─────────────────────────────────────┐
│  core/ modules                      │
│  (Does the actual analysis)         │
│  - Parses emails                    │
│  - Detects spoofing                 │
│  - Generates reports                │
└─────────────────────────────────────┘
```

---

## 📚 Learning Path

**If you're new:**
1. Start with `README.md` (overview)
2. Use GUI to see how it works
3. Read `core/utils.py` (simplest module)
4. Read `core/email_parser.py` (how emails are read)
5. Read other core modules
6. Read GUI/CLI to see how they use core modules

**Every file has lots of comments explaining what it does!**

---

## 💡 Why This Structure?

### Benefits:
✅ **Easy to find things** - Everything in its place  
✅ **No duplication** - Core modules shared by GUI and CLI  
✅ **Easy to learn** - One module = one job  
✅ **Easy to test** - Test core modules separately  
✅ **Easy to extend** - Add new features to core modules

### Example:
Want to add a new detection method?
- Edit only: `core/spoofing_detector.py`
- Both GUI and CLI automatically get the update!

---

## 📝 Code Quality

All code follows these rules:
- ✓ Lots of comments
- ✓ Clear variable names
- ✓ Simple functions
- ✓ One file = one purpose
- ✓ No complex tricks

Perfect for educational use!
