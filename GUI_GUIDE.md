# Email Forensics Analyzer - Quick Start Guide (GUI)

## 🚀 Launch the Application

**Option 1 - Windows (Easiest):**
```
Double-click: run_gui.bat
```

**Option 2 - Command Line:**
```
python forensic_analyzer_gui.py
```

---

## 📖 Using the GUI - 3 Simple Steps

### Step 1: Load Email File 📂

1. Click **"📂 Load MBOX File"** button
2. Select your MBOX email file
   - OR click **"📋 Use Sample File"** to test with provided examples

✅ You'll see: "✓ filename.mbox - X email(s) loaded"

### Step 2: Analyze Emails ▶️

1. Click **"▶ Analyze Emails"** button
2. Wait for analysis to complete (progress bar shows status)

✅ Results appear automatically in the tabs!

### Step 3: View Results 📊

Click through the tabs to see:

- **📋 Summary** - Overall risk assessment and statistics
- **🔍 Details** - Complete email headers and relationship data  
- **⚠️ Threats** - Security threats and spoofing indicators

---

## 💾 Additional Features

### Generate Reports
1. Click **"💾 Generate Reports"** button
2. Reports saved in `forensic_reports/` folder
3. Formats: TXT (readable), JSON (data), CSV (spreadsheet)

### Extract Attachments
1. Click **"📎 Extract Attachments"** button
2. Attachments saved with MD5/SHA-256 hashes
3. Dangerous file types automatically flagged

---

## 🎨 Understanding the Interface

### Color-Coded Risk Levels:
- 🟢 **Green** = Safe
- 🟡 **Yellow** = Low risk
- 🟠 **Orange** = Medium risk
- 🔴 **Red** = High/Critical risk

### Status Bar:
- Shows current operation
- Progress bar for long operations
- Updates in real-time

---

## 💡 Tips

1. **Sample File** - Start with the sample file to learn the interface
2. **Tabs** - All analysis results are organized in tabs
3. **One-Click** - Each button performs complete operations
4. **Thread-Safe** - Analysis runs in background, UI stays responsive

---

## ❓ Troubleshooting

**"No file loaded"**
→ Click "Load MBOX File" or "Use Sample File" first

**"Please analyze emails first"**
→ Click "Analyze Emails" button before generating reports

**Window doesn't open**
→ Make sure Python is installed (3.7+)
→ Run: `python forensic_analyzer_gui.py`

---

## 📚 For More Information

- See `README.md` for detailed documentation
- Use CLI version for advanced features: `python forensic_analyzer.py`
- Demo script for automation: `python demo.py`
