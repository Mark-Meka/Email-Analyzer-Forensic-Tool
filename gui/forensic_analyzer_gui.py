"""
==================================================
EMAIL FORENSICS ANALYZER - GUI VERSION
==================================================

Graphical interface - Simple point and click!

Just 3 steps:
1. Click "Load File" button
2. Click "Analyze" button
3. View results in tabs!

Author: Digital Forensics Project
==================================================
"""

import tkinter as tk
from tkinter import ttk, filedialog, scrolledtext, messagebox
import threading
import os
import sys

# Add core folder to search path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

# Import analysis modules
from core.email_parser import EmailParser
from core.header_analyzer import HeaderAnalyzer
from core.spoofing_detector import SpoofingDetector
from core.relationship_analyzer import RelationshipAnalyzer
from core.attachment_extractor import AttachmentExtractor
from core.report_generator import ReportGenerator


class EmailForensicsGUI:
    """
    GUI Application - Simple to Use!
    
    Everything is buttons - no typing needed!
    """
    
    def __init__(self, root):
        """Set up the window"""
        self.root = root
        self.root.title("🔍 Email Forensics Analyzer")
        self.root.geometry("900x700")
        self.root.configure(bg='#2b2b2b')
        
        # Store data here
        self.emails = []
        self.results = {}
        self.current_file = None
        
        # Build the interface
        self.create_interface()
    
    def create_interface(self):
        """Create all buttons and displays"""
        
        # === TOP BANNER ===
        banner = tk.Frame(self.root, bg='#1e1e1e', height=80)
        banner.pack(fill=tk.X)
        banner.pack_propagate(False)
        
        title = tk.Label(
            banner,
            text="🔍 EMAIL FORENSICS ANALYZER",
            font=('Arial', 20, 'bold'),
            bg='#1e1e1e',
            fg='#4CAF50'
        )
        title.pack(pady=20)
        
        # === MAIN AREA ===
        main_area = tk.Frame(self.root, bg='#2b2b2b')
        main_area.pack(fill=tk.BOTH, expand=True, padx=20, pady=10)
        
        # === LEFT PANEL - BUTTONS ===
        button_panel = tk.Frame(main_area, bg='#363636', width=300)
        button_panel.pack(side=tk.LEFT, fill=tk.Y, padx=(0, 10))
        button_panel.pack_propagate(False)
        
        # File section
        file_box = tk.LabelFrame(
            button_panel,
            text=" 📁 Step 1: Load File ",
            bg='#363636',
            fg='#ffffff',
            font=('Arial', 10, 'bold'),
            padx=10,
            pady=10
        )
        file_box.pack(fill=tk.X, padx=10, pady=10)
        
        self.file_label = tk.Label(
            file_box,
            text="No file loaded",
            bg='#363636',
            fg='#cccccc',
            wraplength=250
        )
        self.file_label.pack(pady=5)
        
        tk.Button(
            file_box,
            text="📂 Choose File",
            command=self.load_file,
            bg='#4CAF50',
            fg='white',
            font=('Arial', 10, 'bold'),
            cursor='hand2',
            relief=tk.FLAT,
            padx=20,
            pady=8
        ).pack(pady=5, fill=tk.X)
        
        tk.Button(
            file_box,
            text="📋 Use Sample",
            command=self.use_sample,
            bg='#2196F3',
            fg='white',
            font=('Arial', 9),
            cursor='hand2',
            relief=tk.FLAT,
            padx=20,
            pady=6
        ).pack(pady=5, fill=tk.X)
        
        # Analysis section
        analyze_box = tk.LabelFrame(
            button_panel,
            text=" 🔬 Step 2: Analyze ",
            bg='#363636',
            fg='#ffffff',
            font=('Arial', 10, 'bold'),
            padx=10,
            pady=10
        )
        analyze_box.pack(fill=tk.X, padx=10, pady=10)
        
        self.analyze_btn = tk.Button(
            analyze_box,
            text="▶ Analyze Emails",
            command=self.analyze,
            bg='#FF9800',
            fg='white',
            font=('Arial', 10, 'bold'),
            cursor='hand2',
            relief=tk.FLAT,
            padx=20,
            pady=10,
            state=tk.DISABLED
        )
        self.analyze_btn.pack(pady=5, fill=tk.X)
        
        # Progress bar
        self.progress = ttk.Progressbar(analyze_box, mode='indeterminate')
        self.progress.pack(pady=10, fill=tk.X)
        
        self.status = tk.Label(
            analyze_box,
            text="Ready",
            bg='#363636',
            fg='#cccccc',
            font=('Arial', 9)
        )
        self.status.pack()
        
        # Actions section
        actions_box = tk.LabelFrame(
            button_panel,
            text=" 📊 Step 3: Results ",
            bg='#363636',
            fg='#ffffff',
            font=('Arial', 10, 'bold'),
            padx=10,
            pady=10
        )
        actions_box.pack(fill=tk.X, padx=10, pady=10)
        
        self.report_btn = tk.Button(
            actions_box,
            text="💾 Save Reports",
            command=self.save_reports,
            bg='#9C27B0',
            fg='white',
            font=('Arial', 10, 'bold'),
            cursor='hand2',
            relief=tk.FLAT,
            padx=20,
            pady=8,
            state=tk.DISABLED
        )
        self.report_btn.pack(pady=5, fill=tk.X)
        
        # === RIGHT PANEL - RESULTS ===
        results_panel = tk.Frame(main_area, bg='#2b2b2b')
        results_panel.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)
        
        # Tabs for different views
        self.tabs = ttk.Notebook(results_panel)
        self.tabs.pack(fill=tk.BOTH, expand=True)
        
        # Summary tab
        summary_tab = tk.Frame(self.tabs, bg='#363636')
        self.tabs.add(summary_tab, text="📋 Summary")
        
        self.summary_display = scrolledtext.ScrolledText(
            summary_tab,
            wrap=tk.WORD,
            bg='#1e1e1e',
            fg='#e0e0e0',
            font=('Consolas', 10)
        )
        self.summary_display.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # Details tab
        details_tab = tk.Frame(self.tabs, bg='#363636')
        self.tabs.add(details_tab, text="🔍 Details")
        
        self.details_display = scrolledtext.ScrolledText(
            details_tab,
            wrap=tk.WORD,
            bg='#1e1e1e',
            fg='#e0e0e0',
            font=('Consolas', 9)
        )
        self.details_display.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # Threats tab
        threats_tab = tk.Frame(self.tabs, bg='#363636')
        self.tabs.add(threats_tab, text="⚠️ Threats")
        
        self.threats_display = scrolledtext.ScrolledText(
            threats_tab,
            wrap=tk.WORD,
            bg='#1e1e1e',
            fg='#e0e0e0',
            font=('Consolas', 10)
        )
        self.threats_display.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        # Show welcome message
        self.show_welcome()
    
    def show_welcome(self):
        """Show welcome message"""
        msg = """
╔══════════════════════════════════════════════════════════╗
║                                                          ║
║         Welcome to Email Forensics Analyzer!             ║
║                                                          ║
╚══════════════════════════════════════════════════════════╝

Quick Start Guide:
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Step 1: 📂 Load an email file
   • Click "Choose File" to browse
   • Or click "Use Sample" for testing

Step 2: ▶️ Click "Analyze Emails"
   • Wait for analysis to complete
   • Progress bar shows status

Step 3: 📊 View results
   • Summary tab - Overall results
   • Details tab - Email headers
   • Threats tab - Security warnings

That's it! Super simple!


Features:
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

✓ Detects spoofed/fake emails
✓ Finds phishing attempts
✓ Checks email authentication
✓ Maps sender relationships
✓ Generates detailed reports


Ready to start!
        """
        self.summary_display.delete(1.0, tk.END)
        self.summary_display.insert(1.0, msg)
    
    def load_file(self):
        """Let user choose a file"""
        path = filedialog.askopenfilename(
            title="Choose Email File",
            filetypes=[("MBOX files", "*.mbox"), ("All files", "*.*")]
        )
        if path:
            self.load_mbox(path)
    
    def use_sample(self):
        """Use the sample email file"""
        sample = os.path.join(os.path.dirname(__file__), '..', 'sample_emails.mbox')
        if os.path.exists(sample):
            self.load_mbox(sample)
        else:
            messagebox.showerror("Error", "Sample file not found!")
    
    def load_mbox(self, path):
        """Load and parse email file"""
        self.status.config(text="Loading...")
        self.progress.start()
        
        def load_thread():
            try:
                parser = EmailParser(path)
                self.emails = parser.parse_mbox()
                self.root.after(0, self.on_load_done, path)
            except Exception as e:
                self.root.after(0, self.on_load_error, str(e))
        
        threading.Thread(target=load_thread, daemon=True).start()
    
    def on_load_done(self, path):
        """File loaded successfully"""
        self.progress.stop()
        self.current_file = path
        
        filename = os.path.basename(path)
        self.file_label.config(text=f"✓ {filename}\n{len(self.emails)} emails")
        self.status.config(text="File loaded!")
        self.analyze_btn.config(state=tk.NORMAL)
        
        msg = f"""
File Loaded! ✅
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

File: {filename}
Emails found: {len(self.emails)}

✅ Ready to analyze!
Click the "Analyze Emails" button to check for threats.
        """
        self.summary_display.delete(1.0, tk.END)
        self.summary_display.insert(1.0, msg)
        
        messagebox.showinfo("Success", f"Loaded {len(self.emails)} emails!")
    
    def on_load_error(self, error):
        """File loading failed"""
        self.progress.stop()
        self.status.config(text="Error loading file")
        messagebox.showerror("Error", f"Failed to load:\n{error}")
    
    def analyze(self):
        """Analyze emails for threats"""
        if not self.emails:
            messagebox.showwarning("Wait", "Load a file first!")
            return
        
        self.status.config(text="Analyzing...")
        self.progress.start()
        self.analyze_btn.config(state=tk.DISABLED)
        
        def analyze_thread():
            try:
                headers_list = []
                spoofing_list = []
                
                for email in self.emails:
                    # Check headers
                    h = HeaderAnalyzer(email)
                    headers = h.analyze()
                    headers_list.append(headers)
                    
                    # Check spoofing
                    s = SpoofingDetector(email, headers)
                    spoofing = s.detect_spoofing()
                    spoofing_list.append(spoofing)
                
                # Check relationships
                r = RelationshipAnalyzer(self.emails)
                relationships = r.analyze_relationships()
                
                self.results = {
                    'total_emails': len(self.emails),
                    'headers': headers_list,
                    'spoofing': spoofing_list,
                    'relationships': relationships,
                    # For reports
                    'header_analyses': headers_list,
                    'spoofing_results_list': spoofing_list,
                    'relationship_analysis': relationships,
                    'header_analysis': headers_list[0] if headers_list else {},
                    'spoofing_results': spoofing_list[0] if spoofing_list else {}
                }
                
                self.root.after(0, self.on_analyze_done)
            except Exception as e:
                self.root.after(0, self.on_analyze_error, str(e))
        
        threading.Thread(target=analyze_thread, daemon=True).start()
    
    def on_analyze_done(self):
        """Analysis complete"""
        self.progress.stop()
        self.status.config(text="Analysis complete!")
        self.analyze_btn.config(state=tk.NORMAL)
        self.report_btn.config(state=tk.NORMAL)
        
        # Show results
        self.show_summary()
        self.show_details()
        self.show_threats()
        
        self.tabs.select(0)  # Show summary tab
        messagebox.showinfo("Done", "Analysis complete! ✅")
    
    def on_analyze_error(self, error):
        """Analysis failed"""
        self.progress.stop()
        self.status.config(text="Analysis failed")
        self.analyze_btn.config(state=tk.NORMAL)
        messagebox.showerror("Error", f"Analysis failed:\n{error}")
    
    def show_summary(self):
        """Show results summary"""
        # Count risks
        risks = {}
        for s in self.results['spoofing']:
            risk = s['risk_level']
            risks[risk] = risks.get(risk, 0) + 1
        
        # Get top senders
        top = self.results['relationships']['top_senders'][:3]
        
        msg = f"""
╔══════════════════════════════════════════════════════════╗
║                  ANALYSIS SUMMARY                        ║
╚══════════════════════════════════════════════════════════╝

📊 Statistics
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Total emails: {self.results['total_emails']}
People involved: {self.results['relationships']['total_participants']}

⚠️ Security Assessment
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""
        
        for risk, count in risks.items():
            icon = {'Safe':'🟢', 'Low':'🟡', 'Medium':'🟠', 'High':'🔴', 'Critical':'🔴'}
            msg += f"{icon.get(risk,'⚪')} {risk}: {count}\n"
        
        dangerous = risks.get('High', 0) + risks.get('Critical', 0)
        if dangerous > 0:
            msg += f"\n⚠️ WARNING: {dangerous} dangerous email(s)!\n"
        else:
            msg += "\n✅ All emails appear safe!\n"
        
        msg += f"""
👥 Top Senders
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
"""
        
        for i, (sender, count) in enumerate(top, 1):
            msg += f"{i}. {sender} ({count})\n"
        
        self.summary_display.delete(1.0, tk.END)
        self.summary_display.insert(1.0, msg)
    
    def show_details(self):
        """Show detailed information"""
        h = self.results['headers'][0]
        basic = h['basic_info']
        auth = h['authentication']
        
        msg = f"""
╔══════════════════════════════════════════════════════════╗
║                  DETAILED ANALYSIS                       ║
╚══════════════════════════════════════════════════════════╝

📧 First Email
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
From: {basic.get('from', 'N/A')}
To: {basic.get('to', 'N/A')}
Subject: {basic.get('subject', 'N/A')}
Date: {h['timestamps']['date_header']}

🔐 Authentication
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
SPF: {auth['spf']}
DKIM: {auth['dkim']}
DMARC: {auth['dmarc']}

👥 Communication Network
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Total participants: {self.results['relationships']['total_participants']}

Top senders:
"""
        for i, (sender, count) in enumerate(self.results['relationships']['top_senders'][:5], 1):
            msg += f"  {i}. {sender}: {count}\n"
        
        self.details_display.delete(1.0, tk.END)
        self.details_display.insert(1.0, msg)
    
    def show_threats(self):
        """Show security threats"""
        total_threats = sum(s['total_indicators'] for s in self.results['spoofing'])
        dangerous = sum(1 for s in self.results['spoofing'] if s['risk_level'] in ['High', 'Critical'])
        
        msg = f"""
╔══════════════════════════════════════════════════════════╗
║                  THREAT ANALYSIS                         ║
╚══════════════════════════════════════════════════════════╝

⚠️ Summary
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Total threat indicators: {total_threats}
High-risk emails: {dangerous}

"""
        
        if dangerous == 0:
            msg += "✅ No high-risk threats detected!\n\n"
        else:
            msg += f"🔴 WARNING: {dangerous} dangerous email(s)!\n\n"
        
        # Show threats from each email
        for i, s in enumerate(self.results['spoofing'], 1):
            if s['is_suspicious']:
                msg += f"━━━ Email #{i} - {s['risk_level']} Risk ━━━\n"
                msg += f"Score: {s['suspicion_score']}\n"
                msg += f"Indicators: {s['total_indicators']}\n\n"
                
                for ind in s['indicators']:
                    icon = {'Critical':'🔴', 'High':'🟠', 'Medium':'🟡'}.get(ind['severity'], '⚪')
                    msg += f"{icon} [{ind['severity']}] {ind['type']}\n"
                    msg += f"   {ind['description']}\n\n"
        
        if total_threats == 0:
            msg += "✅ All emails passed security checks!\n"
        
        self.threats_display.delete(1.0, tk.END)
        self.threats_display.insert(1.0, msg)
    
    def save_reports(self):
        """Generate report files"""
        if not self.results:
            messagebox.showwarning("Wait", "Analyze first!")
            return
        
        self.status.config(text="Generating reports...")
        self.progress.start()
        
        def report_thread():
            try:
                gen = ReportGenerator(self.results)
                reports = gen.generate_all_reports()
                self.root.after(0, self.on_reports_done, reports)
            except Exception as e:
                self.root.after(0, self.on_reports_error, str(e))
        
        threading.Thread(target=report_thread, daemon=True).start()
    
    def on_reports_done(self, reports):
        """Reports generated"""
        self.progress.stop()
        self.status.config(text="Reports saved!")
        
        msg = f"Created {len(reports)} report(s):\n\n"
        for fmt, path in reports.items():
            msg += f"• {fmt.upper()}: {os.path.basename(path)}\n"
        
        messagebox.showinfo("Success", msg)
    
    def on_reports_error(self, error):
        """Report generation failed"""
        self.progress.stop()
        self.status.config(text="Failed")
        messagebox.showerror("Error", f"Failed:\n{error}")


def main():
    """Start the GUI"""
    root = tk.Tk()
    app = EmailForensicsGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
