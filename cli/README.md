# 💻 CLI (Command Line Interface) Folder

This folder contains the command-line versions of the Email Forensics Analyzer.

---

## 📁 Files Here

### `forensic_analyzer.py` - Main CLI Program
**What it does:** Interactive menu-based analyzer
- Shows a menu with options
- Lets you load email files
- Runs analysis
- Shows results
- Generates reports

**How to run:**
```bash
python cli/forensic_analyzer.py
```
Or just double-click: `run_cli.bat`

**Features:**
- ✅ Simple numbered menu
- ✅ Step-by-step workflow
- ✅ Colored output
- ✅ Error messages that make sense
- ✅ Lots of emoji icons 😊

---

### `demo.py` - Quick Demo Script
**What it does:** Automated demo (no user input needed)
- Loads sample emails automatically
- Runs full analysis
- Shows results
- Generates reports

**How to run:**
```bash
python cli/demo.py
```

**Use this when:**
- Testing the tool
- Showing how it works
- Automating analysis

---

## 🎯 Which Should You Use?

**Use `forensic_analyzer.py` if you want to:**
- Analyze your own email files
- Go step-by-step
- See detailed menu options
- Have full control

**Use `demo.py` if you want to:**
- Quick test with sample emails  
- See it work automatically
- No user input needed
- Fast demo for presentations

---

## 📚 Code Structure

Both files are **heavily commented** and easy to understand:

```python
# Example from forensic_analyzer.py:

def load_file(self):
    """Load an MBOX email file"""
    
    # Step 1: Ask user for file path
    print("Enter file path:")
    path = input("👉 ").strip()
    
    # Step 2: Check if file exists
    if not os.path.exists(path):
        print_error("File not found!")
        return
    
    # Step 3: Parse the file
    parser = EmailParser(path)
    self.emails = parser.parse_mbox()
```

---

## 💡 Learning Tips

1. **Start with the menu** - Read `forensic_analyzer.py` line by line
2. **Follow the flow** - See how it uses core modules
3. **Run the demo** - Execute `demo.py` to see it work
4. **Modify it** - Try changing menu text or colors
5. **Add features** - Try adding your own menu options!

---

## 🎨 Why CLI?

**Advantages:**
- ✅ Works everywhere (Windows, Mac, Linux)
- ✅ Can be automated (scripts)
- ✅ Fast for experts
- ✅ Uses less memory than GUI
- ✅ Easy to run on servers

**When to use CLI vs GUI:**
- **CLI:** Automation, servers, scripting, batch processing
- **GUI:** Beginners, demos, one-time analysis, visual learners

---

## 🚀 Quick Start

```bash
# Run interactive version
python cli/forensic_analyzer.py

# Or use the shortcut
run_cli.bat

# Run automated demo
python cli/demo.py
```

That's it! Simple and powerful! 🔥
