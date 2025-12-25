"""
Quick Start Demo Script
Demonstrates how to use the Email Forensics Analyzer programmatically
"""

from email_parser import EmailParser
from header_analyzer import HeaderAnalyzer
from spoofing_detector import SpoofingDetector
from relationship_analyzer import RelationshipAnalyzer
from attachment_extractor import AttachmentExtractor
from report_generator import ReportGenerator
from utils import print_header, print_success, print_info, Colors


def quick_demo():
    """Run a quick demonstration of the analyzer"""
    
    print_header("EMAIL FORENSICS ANALYZER - QUICK DEMO")
    
    # 1. Parse MBOX file
    print_info("Step 1: Parsing sample_emails.mbox...")
    parser = EmailParser("sample_emails.mbox")
    emails = parser.parse_mbox()
    
    if not emails:
        print("Error: Could not load emails")
        return
    
    print_success(f"Loaded {len(emails)} emails\n")
    
    # 2. Analyze first email
    print_info("Step 2: Analyzing first email...")
    email = emails[0]
    
    # Header analysis
    header_analyzer = HeaderAnalyzer(email)
    header_analysis = header_analyzer.analyze()
    
    # Display basic info
    basic = header_analysis.get('basic_info', {})
    print(f"\n{Colors.CYAN}Email Details:{Colors.ENDC}")
    print(f"  From: {basic.get('from', 'N/A')}")
    print(f"  To: {basic.get('to', 'N/A')}")
    print(f"  Subject: {basic.get('subject', 'N/A')}")
    
    # 3. Spoofing detection
    print(f"\n{Colors.CYAN}Spoofing Detection:{Colors.ENDC}")
    spoofing_detector = SpoofingDetector(email, header_analysis)
    spoofing_results = spoofing_detector.detect_spoofing()
    
    risk = spoofing_results.get('risk_level', 'Unknown')
    color = Colors.GREEN if risk == 'Safe' else Colors.YELLOW if risk == 'Low' else Colors.RED
    print(f"  Risk Level: {color}{risk}{Colors.ENDC}")
    print(f"  Indicators: {spoofing_results.get('total_indicators', 0)}")
    
    # 4. Analyze all emails for relationships
    print(f"\n{Colors.CYAN}Communication Relationships:{Colors.ENDC}")
    rel_analyzer = RelationshipAnalyzer(emails)
    rel_analysis = rel_analyzer.analyze_relationships()
    
    print(f"  Total Participants: {rel_analysis.get('total_participants', 0)}")
    print(f"  Total Emails: {len(emails)}")
    
    # Show top sender
    top_senders = rel_analysis.get('top_senders', [])
    if top_senders:
        print(f"\n  Top Sender: {top_senders[0][0]} ({top_senders[0][1]} emails)")
    
    # 5. Check for high-risk emails
    print(f"\n{Colors.CYAN}Security Summary:{Colors.ENDC}")
    
    high_risk_count = 0
    for email_item in emails:
        h_analysis = HeaderAnalyzer(email_item).analyze()
        s_results = SpoofingDetector(email_item, h_analysis).detect_spoofing()
        if s_results.get('risk_level') in ['High', 'Critical']:
            high_risk_count += 1
    
    if high_risk_count > 0:
        print(f"  {Colors.RED}⚠ Found {high_risk_count} high-risk email(s)!{Colors.ENDC}")
    else:
        print(f"  {Colors.GREEN}✓ All emails appear safe{Colors.ENDC}")
    
    # 6. Generate report
    print(f"\n{Colors.CYAN}Generating Report:{Colors.ENDC}")
    
    analysis_data = {
        'total_emails': len(emails),
        'header_analysis': header_analysis,
        'spoofing_results': spoofing_results,
        'relationship_analysis': rel_analysis
    }
    
    generator = ReportGenerator(analysis_data)
    reports = generator.generate_all_reports('demo_report')
    
    if reports:
        print_success(f"Generated {len(reports)} report(s)!")
        for format_type, path in reports.items():
            print(f"  - {path}")
    
    print_header("DEMO COMPLETE")
    print(f"\n{Colors.BOLD}To use the interactive interface, run:{Colors.ENDC}")
    print(f"  python forensic_analyzer.py\n")


if __name__ == "__main__":
    try:
        quick_demo()
    except Exception as e:
        print(f"Error: {e}")
        import traceback
        traceback.print_exc()
