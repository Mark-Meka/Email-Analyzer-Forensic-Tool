"""
Report Generator Module
Creates comprehensive forensic analysis reports
"""

import json
import csv
from datetime import datetime
from .utils import print_info, print_success, print_error, format_datetime


class ReportGenerator:
    """Generates forensic analysis reports in multiple formats"""
    
    def __init__(self, analysis_data):
        """
        Initialize report generator
        
        Args:
            analysis_data: Dictionary containing all analysis results
        """
        self.data = analysis_data
        self.report_dir = 'forensic_reports'
    
    def generate_all_reports(self, base_filename='email_forensic_report'):
        """
        Generate reports in all formats
        
        Args:
            base_filename: Base name for report files
            
        Returns:
            Dictionary with paths to generated reports
        """
        from .utils import create_directory
        create_directory(self.report_dir)
        
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        base_path = f"{self.report_dir}/{base_filename}_{timestamp}"
        
        reports = {}
        
        # Generate text report
        txt_path = f"{base_path}.txt"
        if self.generate_text_report(txt_path):
            reports['text'] = txt_path
        
        # Generate JSON report
        json_path = f"{base_path}.json"
        if self.generate_json_report(json_path):
            reports['json'] = json_path
        
        # Generate CSV report
        csv_path = f"{base_path}.csv"
        if self.generate_csv_report(csv_path):
            reports['csv'] = csv_path
        
        return reports
    
    def generate_text_report(self, output_path):
        """Generate human-readable text report"""
        try:
            with open(output_path, 'w', encoding='utf-8') as f:
                f.write("="*80 + "\n")
                f.write(" EMAIL FORENSIC ANALYSIS REPORT\n")
                f.write("="*80 + "\n\n")
                
                # Metadata
                f.write(f"Report Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write(f"Analysis Tool: Email Forensics Analyzer v1.0\n\n")
                
                # Executive Summary
                self._write_executive_summary(f)
                
                # Email Details
                self._write_email_details(f)
                
                # Header Analysis
                self._write_header_analysis(f)
                
                # Spoofing Detection
                self._write_spoofing_analysis(f)
                
                # Attachments
                self._write_attachment_analysis(f)
                
                # Relationship Analysis
                self._write_relationship_analysis(f)
                
                # Recommendations
                self._write_recommendations(f)
            
            print_success(f"Text report saved: {output_path}")
            return True
            
        except Exception as e:
            print_error(f"Failed to generate text report: {str(e)}")
            return False
    
    def _write_executive_summary(self, f):
        """Write executive summary section"""
        f.write("-"*80 + "\n")
        f.write("EXECUTIVE SUMMARY\n")
        f.write("-"*80 + "\n\n")
        
        total_emails = self.data.get('total_emails', 0)
        f.write(f"Total Emails Analyzed: {total_emails}\n")
        
        # Spoofing summary
        if 'spoofing_results' in self.data:
            spoofing = self.data['spoofing_results']
            risk = spoofing.get('risk_level', 'Unknown')
            f.write(f"Overall Risk Level: {risk}\n")
            f.write(f"Suspicious Indicators: {spoofing.get('total_indicators', 0)}\n")
        
        # Attachment summary
        if 'attachment_summary' in self.data:
            att = self.data['attachment_summary']
            f.write(f"Total Attachments: {att.get('total_attachments', 0)}\n")
            f.write(f"Suspicious Files: {att.get('suspicious_files', 0)}\n")
        
        f.write("\n")
    
    def _write_email_details(self, f):
        """Write email details section"""
        f.write("-"*80 + "\n")
        f.write("EMAIL DETAILS\n")
        f.write("-"*80 + "\n\n")
        
        if 'header_analysis' in self.data:
            basic = self.data['header_analysis'].get('basic_info', {})
            timestamps = self.data['header_analysis'].get('timestamps', {})
            
            f.write(f"From: {basic.get('from', 'N/A')}\n")
            f.write(f"From Address: {basic.get('from_address', 'N/A')}\n")
            f.write(f"From Domain: {basic.get('from_domain', 'N/A')}\n")
            f.write(f"To: {basic.get('to', 'N/A')}\n")
            f.write(f"Subject: {basic.get('subject', 'N/A')}\n")
            f.write(f"Date: {timestamps.get('date_header', 'N/A')}\n")
            f.write(f"Message-ID: {self.data['header_analysis'].get('message_id', 'N/A')}\n")
            
            return_path = basic.get('return_path', '')
            if return_path:
                f.write(f"Return-Path: {return_path}\n")
            
            reply_to = basic.get('reply_to', '')
            if reply_to:
                f.write(f"Reply-To: {reply_to}\n")
        
        f.write("\n")
    
    def _write_header_analysis(self, f):
        """Write header analysis section"""
        f.write("-"*80 + "\n")
        f.write("HEADER ANALYSIS\n")
        f.write("-"*80 + "\n\n")
        
        if 'header_analysis' in self.data:
            analysis = self.data['header_analysis']
            
            # Authentication
            auth = analysis.get('authentication', {})
            f.write("Authentication Results:\n")
            f.write(f"  SPF: {auth.get('spf', 'N/A')}\n")
            f.write(f"  DKIM: {auth.get('dkim', 'N/A')}\n")
            f.write(f"  DMARC: {auth.get('dmarc', 'N/A')}\n\n")
            
            # IP Addresses
            ips = analysis.get('ip_addresses', [])
            if ips:
                f.write(f"IP Addresses Found ({len(ips)}):\n")
                for ip in ips:
                    f.write(f"  - {ip}\n")
                f.write("\n")
            
            # Message Route
            route = analysis.get('message_route', [])
            if route:
                f.write("Message Route (Received Headers):\n")
                for i, hop in enumerate(route, 1):
                    f.write(f"  {i}. {hop}\n")
        
        f.write("\n")
    
    def _write_spoofing_analysis(self, f):
        """Write spoofing analysis section"""
        f.write("-"*80 + "\n")
        f.write("SPOOFING & PHISHING ANALYSIS\n")
        f.write("-"*80 + "\n\n")
        
        if 'spoofing_results' in self.data:
            results = self.data['spoofing_results']
            
            f.write(f"Risk Level: {results.get('risk_level', 'Unknown')}\n")
            f.write(f"Suspicion Score: {results.get('suspicion_score', 0)}\n")
            f.write(f"Is Suspicious: {'Yes' if results.get('is_suspicious') else 'No'}\n")
            f.write(f"Indicators Found: {results.get('total_indicators', 0)}\n\n")
            
            indicators = results.get('indicators', [])
            if indicators:
                f.write("Detected Issues:\n\n")
                for i, indicator in enumerate(indicators, 1):
                    f.write(f"{i}. [{indicator['severity']}] {indicator['type']}\n")
                    f.write(f"   Description: {indicator['description']}\n")
                    f.write(f"   Details: {indicator['details']}\n\n")
            else:
                f.write("No spoofing indicators detected.\n")
        
        f.write("\n")
    
    def _write_attachment_analysis(self, f):
        """Write attachment analysis section"""
        f.write("-"*80 + "\n")
        f.write("ATTACHMENT ANALYSIS\n")
        f.write("-"*80 + "\n\n")
        
        if 'attachment_summary' in self.data:
            summary = self.data['attachment_summary']
            
            f.write(f"Total Attachments: {summary.get('total_attachments', 0)}\n")
            f.write(f"Total Size: {summary.get('total_size_human', '0 B')}\n")
            f.write(f"Suspicious Files: {summary.get('suspicious_files', 0)}\n\n")
            
            file_types = summary.get('file_types', {})
            if file_types:
                f.write("File Types:\n")
                for ext, count in sorted(file_types.items(), key=lambda x: x[1], reverse=True):
                    f.write(f"  .{ext}: {count}\n")
                f.write("\n")
        
        if 'attachments' in self.data:
            attachments = self.data['attachments']
            if attachments:
                f.write("Attachment Details:\n\n")
                for i, att in enumerate(attachments, 1):
                    f.write(f"{i}. {att['filename']}\n")
                    f.write(f"   Size: {att['size_human']}\n")
                    f.write(f"   Type: {att['content_type']}\n")
                    f.write(f"   MD5: {att['md5']}\n")
                    f.write(f"   SHA256: {att['sha256']}\n")
                    if att.get('is_suspicious'):
                        f.write("   WARNING: Potentially dangerous file type!\n")
                    f.write("\n")
        
        f.write("\n")
    
    def _write_relationship_analysis(self, f):
        """Write relationship analysis section"""
        f.write("-"*80 + "\n")
        f.write("COMMUNICATION RELATIONSHIP ANALYSIS\n")
        f.write("-"*80 + "\n\n")
        
        if 'relationship_analysis' in self.data:
            rel = self.data['relationship_analysis']
            
            f.write(f"Total Unique Participants: {rel.get('total_participants', 0)}\n\n")
            
            # Top senders
            top_senders = rel.get('top_senders', [])
            if top_senders:
                f.write("Top Email Senders:\n")
                for i, (sender, count) in enumerate(top_senders[:5], 1):
                    f.write(f"  {i}. {sender}: {count} emails\n")
                f.write("\n")
            
            # Top receivers
            top_receivers = rel.get('top_receivers', [])
            if top_receivers:
                f.write("Top Email Receivers:\n")
                for i, (receiver, count) in enumerate(top_receivers[:5], 1):
                    f.write(f"  {i}. {receiver}: {count} emails\n")
                f.write("\n")
            
            # Most active pairs
            active_pairs = rel.get('most_active_pairs', [])
            if active_pairs:
                f.write("Most Active Communication Pairs:\n")
                for i, (sender, receiver, count) in enumerate(active_pairs[:5], 1):
                    f.write(f"  {i}. {sender} → {receiver}: {count} emails\n")
        
        f.write("\n")
    
    def _write_recommendations(self, f):
        """Write recommendations section"""
        f.write("-"*80 + "\n")
        f.write("RECOMMENDATIONS\n")
        f.write("-"*80 + "\n\n")
        
        recommendations = []
        
        # Check spoofing results
        if 'spoofing_results' in self.data:
            risk = self.data['spoofing_results'].get('risk_level', '')
            if risk in ['High', 'Critical']:
                recommendations.append("⚠ HIGH PRIORITY: This email shows strong indicators of spoofing/phishing.")
                recommendations.append("   Do not click any links or open attachments.")
                recommendations.append("   Verify sender through alternative communication channel.")
            elif risk == 'Medium':
                recommendations.append("⚠ CAUTION: This email shows some suspicious indicators.")
                recommendations.append("   Exercise caution with links and attachments.")
        
        # Check authentication
        if 'header_analysis' in self.data:
            auth = self.data['header_analysis'].get('authentication', {})
            if 'fail' in str(auth.get('spf', '')).lower():
                recommendations.append("• SPF authentication failed - sender may not be authorized.")
            if 'fail' in str(auth.get('dkim', '')).lower():
                recommendations.append("• DKIM authentication failed - message may have been modified.")
        
        # Check attachments
        if 'attachment_summary' in self.data:
            if self.data['attachment_summary'].get('suspicious_files', 0) > 0:
                recommendations.append("• Suspicious file attachments detected - do not execute.")
        
        if not recommendations:
            recommendations.append("✓ No immediate security concerns detected.")
            recommendations.append("  However, always exercise caution with unexpected emails.")
        
        for rec in recommendations:
            f.write(f"{rec}\n")
        
        f.write("\n" + "="*80 + "\n")
        f.write("END OF REPORT\n")
        f.write("="*80 + "\n")
    
    def generate_json_report(self, output_path):
        """Generate machine-readable JSON report"""
        try:
            report_data = {
                'metadata': {
                    'generated': datetime.now().isoformat(),
                    'tool': 'Email Forensics Analyzer',
                    'version': '1.0'
                },
                'analysis': self.data
            }
            
            with open(output_path, 'w', encoding='utf-8') as f:
                json.dump(report_data, f, indent=2, default=str)
            
            print_success(f"JSON report saved: {output_path}")
            return True
            
        except Exception as e:
            print_error(f"Failed to generate JSON report: {str(e)}")
            return False
    
    def generate_csv_report(self, output_path):
        """Generate CSV report with key findings"""
        try:
            with open(output_path, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                
                # Header
                writer.writerow(['Category', 'Field', 'Value'])
                
                # Email details
                if 'header_analysis' in self.data:
                    basic = self.data['header_analysis'].get('basic_info', {})
                    writer.writerow(['Email', 'From', basic.get('from_address', '')])
                    writer.writerow(['Email', 'To', basic.get('to_address', '')])
                    writer.writerow(['Email', 'Subject', basic.get('subject', '')])
                    writer.writerow(['Email', 'Date', self.data['header_analysis'].get('timestamps', {}).get('date_header', '')])
                
                # Spoofing results
                if 'spoofing_results' in self.data:
                    sp = self.data['spoofing_results']
                    writer.writerow(['Security', 'Risk Level', sp.get('risk_level', '')])
                    writer.writerow(['Security', 'Suspicion Score', sp.get('suspicion_score', '')])
                    writer.writerow(['Security', 'Indicators Found', sp.get('total_indicators', '')])
                
                # Attachments
                if 'attachment_summary' in self.data:
                    att = self.data['attachment_summary']
                    writer.writerow(['Attachments', 'Total', att.get('total_attachments', 0)])
                    writer.writerow(['Attachments', 'Suspicious', att.get('suspicious_files', 0)])
            
            print_success(f"CSV report saved: {output_path}")
            return True
            
        except Exception as e:
            print_error(f"Failed to generate CSV report: {str(e)}")
            return False
