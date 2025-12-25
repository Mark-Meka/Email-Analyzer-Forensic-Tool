"""
Header Analyzer Module
Analyzes email headers to extract forensic information
"""

import re
from .utils import extract_email_address, extract_domain, parse_email_date, format_datetime


class HeaderAnalyzer:
    """Analyzes email headers for forensic evidence"""
    
    def __init__(self, email_data):
        """
        Initialize analyzer with email data
        
        Args:
            email_data: Dictionary containing email headers
        """
        self.headers = email_data.get('headers', {})
        self.analysis_results = {}
    
    def analyze(self):
        """
        Perform complete header analysis
        
        Returns:
            Dictionary with analysis results
        """
        self.analysis_results = {
            'basic_info': self._analyze_basic_info(),
            'authentication': self._analyze_authentication(),
            'ip_addresses': self._extract_ip_addresses(),
            'message_route': self._analyze_message_route(),
            'timestamps': self._analyze_timestamps(),
            'message_id': self.headers.get('Message-ID', ''),
            'all_headers': self.headers
        }
        
        return self.analysis_results
    
    def _analyze_basic_info(self):
        """Extract basic email information"""
        from_header = self.headers.get('From', '')
        to_header = self.headers.get('To', '')
        
        return {
            'from': from_header,
            'from_address': extract_email_address(from_header),
            'from_domain': extract_domain(extract_email_address(from_header)),
            'to': to_header,
            'to_address': extract_email_address(to_header),
            'to_domain': extract_domain(extract_email_address(to_header)),
            'subject': self.headers.get('Subject', ''),
            'cc': self.headers.get('Cc', ''),
            'bcc': self.headers.get('Bcc', ''),
            'reply_to': self.headers.get('Reply-To', ''),
            'return_path': self.headers.get('Return-Path', '')
        }
    
    def _analyze_authentication(self):
        """Analyze authentication headers (SPF, DKIM, DMARC)"""
        auth_results = {
            'spf': 'Not found',
            'dkim': 'Not found',
            'dmarc': 'Not found',
            'raw_authentication_results': []
        }
        
        # Check Authentication-Results header
        auth_header = self.headers.get('Authentication-Results', '')
        if auth_header:
            auth_results['raw_authentication_results'].append(auth_header)
            
            # Parse SPF
            if 'spf=' in auth_header.lower():
                spf_match = re.search(r'spf=(\w+)', auth_header, re.IGNORECASE)
                if spf_match:
                    auth_results['spf'] = spf_match.group(1)
            
            # Parse DKIM
            if 'dkim=' in auth_header.lower():
                dkim_match = re.search(r'dkim=(\w+)', auth_header, re.IGNORECASE)
                if dkim_match:
                    auth_results['dkim'] = dkim_match.group(1)
            
            # Parse DMARC
            if 'dmarc=' in auth_header.lower():
                dmarc_match = re.search(r'dmarc=(\w+)', auth_header, re.IGNORECASE)
                if dmarc_match:
                    auth_results['dmarc'] = dmarc_match.group(1)
        
        # Check Received-SPF header
        received_spf = self.headers.get('Received-SPF', '')
        if received_spf and auth_results['spf'] == 'Not found':
            if received_spf.lower().startswith('pass'):
                auth_results['spf'] = 'pass'
            elif received_spf.lower().startswith('fail'):
                auth_results['spf'] = 'fail'
        
        return auth_results
    
    def _extract_ip_addresses(self):
        """Extract IP addresses from headers"""
        ip_addresses = []
        
        # Regular expression for IPv4 addresses
        ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
        
        # Check Received headers
        received_headers = []
        for key, value in self.headers.items():
            if key.lower() == 'received':
                received_headers.append(value)
        
        # Extract IPs from Received headers
        for received in received_headers:
            ips = re.findall(ip_pattern, received)
            for ip in ips:
                # Filter out private IPs if needed (keeping all for now)
                if ip not in ip_addresses:
                    ip_addresses.append(ip)
        
        # Also check X-Originating-IP
        x_orig_ip = self.headers.get('X-Originating-IP', '')
        if x_orig_ip:
            ips = re.findall(ip_pattern, x_orig_ip)
            ip_addresses.extend([ip for ip in ips if ip not in ip_addresses])
        
        return ip_addresses
    
    def _analyze_message_route(self):
        """Analyze the route the message took (Received headers)"""
        route = []
        
        # Collect all Received headers
        for key, value in self.headers.items():
            if key.lower() == 'received':
                route.append(value)
        
        # Reverse to show chronological order (oldest first)
        route.reverse()
        
        return route
    
    def _analyze_timestamps(self):
        """Analyze date and time information"""
        date_header = self.headers.get('Date', '')
        date_obj = parse_email_date(date_header)
        
        return {
            'date_header': date_header,
            'parsed_date': format_datetime(date_obj),
            'timestamp': date_obj
        }
    
    def get_sender_info(self):
        """Get comprehensive sender information"""
        basic = self.analysis_results.get('basic_info', {})
        return {
            'display_from': basic.get('from', ''),
            'email_address': basic.get('from_address', ''),
            'domain': basic.get('from_domain', ''),
            'return_path': basic.get('return_path', ''),
            'reply_to': basic.get('reply_to', '')
        }
    
    def get_recipient_info(self):
        """Get recipient information"""
        basic = self.analysis_results.get('basic_info', {})
        return {
            'to': basic.get('to_address', ''),
            'cc': basic.get('cc', ''),
            'bcc': basic.get('bcc', '')
        }
    
    def get_authentication_status(self):
        """Get authentication check results"""
        return self.analysis_results.get('authentication', {})
    
    def print_analysis(self):
        """Print formatted analysis results"""
        from .utils import print_header, Colors
        
        print_header("EMAIL HEADER ANALYSIS")
        
        basic = self.analysis_results.get('basic_info', {})
        print(f"{Colors.BOLD}From:{Colors.ENDC} {basic.get('from', 'N/A')}")
        print(f"{Colors.BOLD}To:{Colors.ENDC} {basic.get('to', 'N/A')}")
        print(f"{Colors.BOLD}Subject:{Colors.ENDC} {basic.get('subject', 'N/A')}")
        print(f"{Colors.BOLD}Date:{Colors.ENDC} {self.analysis_results.get('timestamps', {}).get('date_header', 'N/A')}")
        
        print(f"\n{Colors.CYAN}Authentication Results:{Colors.ENDC}")
        auth = self.analysis_results.get('authentication', {})
        print(f"  SPF: {auth.get('spf', 'N/A')}")
        print(f"  DKIM: {auth.get('dkim', 'N/A')}")
        print(f"  DMARC: {auth.get('dmarc', 'N/A')}")
        
        ips = self.analysis_results.get('ip_addresses', [])
        if ips:
            print(f"\n{Colors.CYAN}IP Addresses Found:{Colors.ENDC}")
            for ip in ips:
                print(f"  - {ip}")
