"""
==================================================
EMAIL FORENSICS ANALYZER - SIMPLIFIED CLI VERSION
==================================================

This is the command-line interface version.
Easy to understand with lots of comments!

How to use:
1. Load an email file
2. Analyze it for threats
3. View the results
4. Generate reports

Author: Digital Forensics Project
==================================================
"""

# Import system libraries
import os
import sys

# Add core folder to Python's search path so we can import from it
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

# Import our core analysis modules
from core.email_parser import EmailParser
from core.header_analyzer import HeaderAnalyzer
from core.spoofing_detector import SpoofingDetector
from core.relationship_analyzer import RelationshipAnalyzer
from core.attachment_extractor import AttachmentExtractor
from core.report_generator import ReportGenerator
from core.utils import print_header, print_success, print_error, print_info, Colors


class SimpleEmailAnalyzer:
    """
    Main class for analyzing emails
    
    This controls everything:
    - Loading email files
    - Running analysis  
    - Showing results
    - Generating reports
    """
    
    def __init__(self):
        """Set up empty variables when program starts"""
        self.emails = []  # Will store all emails we load
        self.current_file = None  # Path to current file
        self.results = {}  # Will store analysis results
    
    def run(self):
        """Main program loop - shows menu and handles user choices"""
        self.show_welcome()
        
        # Keep showing menu until user quits
        while True:
            self.show_menu()
            choice = input("\n👉 Your choice: ").strip()
            
            # Do different things based on user's choice
            if choice == '1':
                self.load_file()
            elif choice == '2':
                self.analyze()
            elif choice == '3':
                self.view_results()
            elif choice == '4':
                self.generate_reports()
            elif choice == '0':
                print_success("Goodbye! Stay safe! 👋")
                break
            else:
                print_error("❌ Invalid choice. Please enter 1, 2, 3, 4, or 0")
            
            input("\nPress Enter to continue...")
    
    def show_welcome(self):
        """Show welcome message"""
        print("\n" + "="*60)
        print("🔍 EMAIL FORENSICS ANALYZER - SIMPLE VERSION")
        print("   Detect Spoofed & Phishing Emails")
        print("="*60 + "\n")
    
    def show_menu(self):
        """Show main menu"""
        print_header("MAIN MENU")
        
        # Show current status
        if self.current_file:
            print(f"{Colors.GREEN}✓ File loaded: {os.path.basename(self.current_file)}")
            print(f"  Emails: {len(self.emails)}{Colors.ENDC}\n")
        else:
            print(f"{Colors.YELLOW}⚠ No file loaded yet{Colors.ENDC}\n")
        
        # Show options - simple and clear!
        print("1️⃣  Load Email File")
        print("2️⃣  Analyze for Threats")
        print("3️⃣  View Results")
        print("4️⃣  Generate Reports")
        print("0️⃣  Exit")
    
    def load_file(self):
        """Load an MBOX email file"""
        print_header("LOAD EMAIL FILE")
        
        print("📁 Enter file path (or press Enter for sample file):")
        path = input("👉 ").strip().strip('"').strip("'")
        
        # Use sample file if user pressed Enter
        if not path:
            path = os.path.join(os.path.dirname(__file__), '..', 'sample_emails.mbox')
            print(f"Using sample file: {path}")
        
        # Check if file exists
        if not os.path.exists(path):
            print_error(f"❌ File not found: {path}")
            return
        
        # Parse the file
        print_info("📖 Reading emails...")
        parser = EmailParser(path)
        self.emails = parser.parse_mbox()
        
        if self.emails:
            self.current_file = path
            print_success(f"✅ Loaded {len(self.emails)} email(s)!")
        else:
            print_error("❌ No emails found in file")
    
    def analyze(self):
        """Analyze emails for threats"""
        if not self.emails:
            print_error("❌ No emails loaded! Use option 1 first.")
            return
        
        print_header("ANALYZING EMAILS")
        print_info(f"🔬 Checking {len(self.emails)} email(s) for threats...\n")
        
        # Lists to store results
        headers_list = []
        spoofing_list = []
        
        # Analyze each email
        for i, email in enumerate(self.emails, 1):
            print(f"  Analyzing email {i}/{len(self.emails)}...")
            
            # Check headers
            header_check = HeaderAnalyzer(email)
            headers = header_check.analyze()
            headers_list.append(headers)
            
            # Check for spoofing
            spoof_check = SpoofingDetector(email, headers)
            spoofing = spoof_check.detect_spoofing()
            spoofing_list.append(spoofing)
        
        # Check relationships
        print("  Mapping relationships...")
        relationship_check = RelationshipAnalyzer(self.emails)
        relationships = relationship_check.analyze_relationships()
        
        # Save all results
        self.results = {
            'total_emails': len(self.emails),
            'headers': headers_list,
            'spoofing': spoofing_list,
            'relationships': relationships
        }
        
        # Show summary
        print()
        dangerous = sum(1 for s in spoofing_list if s['risk_level'] in ['High', 'Critical'])
        
        if dangerous > 0:
            print(f"{Colors.RED}⚠️  WARNING: {dangerous} dangerous email(s) found!{Colors.ENDC}")
        else:
            print(f"{Colors.GREEN}✅ All emails appear safe!{Colors.ENDC}")
    
    def view_results(self):
        """Show analysis results"""
        if not self.results:
            print_error("❌ No results yet! Use option 2 to analyze first.")
            return
        
        print_header("RESULTS")
        
        # Basic stats
        print(f"📊 Total emails: {self.results['total_emails']}")
        print(f"👥 People involved: {self.results['relationships']['total_participants']}\n")
        
        # Risk breakdown
        print(f"{Colors.BOLD}🚨 RISK LEVELS:{Colors.ENDC}")
        
        risk_count = {}
        for spoof in self.results['spoofing']:
            risk = spoof['risk_level']
            risk_count[risk] = risk_count.get(risk, 0) + 1
        
        for risk, count in sorted(risk_count.items()):
            icon = {'Safe': '🟢', 'Low': '🟡', 'Medium': '🟠', 'High': '🔴', 'Critical': '🔴'}
            print(f"{icon.get(risk, '⚪')} {risk}: {count}")
        
        # Top senders
        print(f"\n{Colors.BOLD}📧 TOP SENDERS:{Colors.ENDC}")
        for i, (sender, count) in enumerate(self.results['relationships']['top_senders'][:3], 1):
            print(f"{i}. {sender} ({count} emails)")
    
    def generate_reports(self):
        """Create report files"""
        if not self.results:
            print_error("❌ No results to save! Analyze first (option 2).")
            return
        
        print_header("GENERATING REPORTS")
        print_info("💾 Creating report files...")
        
        # Prepare data for report generator
        report_data = {
            'total_emails': self.results['total_emails'],
            'header_analyses': self.results['headers'],
            'spoofing_results_list': self.results['spoofing'],
            'relationship_analysis': self.results['relationships'],
            'header_analysis': self.results['headers'][0] if self.results['headers'] else {},
            'spoofing_results': self.results['spoofing'][0] if self.results['spoofing'] else {}
        }
        
        generator = ReportGenerator(report_data)
        reports = generator.generate_all_reports()
        
        if reports:
            print_success(f"✅ Created {len(reports)} report(s)!")
            for format_type, path in reports.items():
                print(f"   📄 {format_type.upper()}: {os.path.basename(path)}")
        else:
            print_error("❌ Failed to create reports")


def main():
    """Start the program"""
    try:
        analyzer = SimpleEmailAnalyzer()
        analyzer.run()
    except KeyboardInterrupt:
        print("\n\n👋 Stopped by user")
    except Exception as e:
        print_error(f"❌ Error: {e}")


if __name__ == "__main__":
    main()
