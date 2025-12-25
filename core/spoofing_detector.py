"""
Spoofing Detection Module
Detects email spoofing and phishing indicators
"""

import re
from .utils import extract_email_address, extract_domain


class SpoofingDetector:
    """Detects email spoofing and suspicious patterns"""
    
    def __init__(self, email_data, header_analysis):
        """
        Initialize detector with email data
        
        Args:
            email_data: Dictionary containing email data
            header_analysis: HeaderAnalyzer analysis results
        """
        self.email_data = email_data
        self.header_analysis = header_analysis
        self.headers = email_data.get('headers', {})
        self.body = email_data.get('body', '')
        self.suspicion_score = 0
        self.indicators = []
    
    def detect_spoofing(self):
        """
        Run all spoofing detection tests
        
        Returns:
            Dictionary with detection results
        """
        # Run all detection methods
        self._check_from_return_path_mismatch()
        self._check_authentication_failures()
        self._check_display_name_spoofing()
        self._check_suspicious_domains()
        self._check_phishing_keywords()
        self._check_urgent_language()
        self._check_lookalike_domains()
        self._check_mismatched_urls()
        
        # Determine risk level
        risk_level = self._calculate_risk_level()
        
        return {
            'is_suspicious': self.suspicion_score > 0,
            'suspicion_score': self.suspicion_score,
            'risk_level': risk_level,
            'indicators': self.indicators,
            'total_indicators': len(self.indicators)
        }
    
    def _check_from_return_path_mismatch(self):
        """Check if From and Return-Path domains match"""
        basic_info = self.header_analysis.get('basic_info', {})
        from_address = basic_info.get('from_address', '')
        return_path = extract_email_address(basic_info.get('return_path', ''))
        
        if from_address and return_path:
            from_domain = extract_domain(from_address)
            return_domain = extract_domain(return_path)
            
            if from_domain and return_domain and from_domain != return_domain:
                self.suspicion_score += 3
                self.indicators.append({
                    'type': 'Header Mismatch',
                    'severity': 'High',
                    'description': f'From domain ({from_domain}) does not match Return-Path domain ({return_domain})',
                    'details': f'From: {from_address}, Return-Path: {return_path}'
                })
    
    def _check_authentication_failures(self):
        """Check for authentication failures"""
        auth = self.header_analysis.get('authentication', {})
        
        # Check SPF
        spf = auth.get('spf', '').lower()
        if 'fail' in spf or 'softfail' in spf:
            self.suspicion_score += 4
            self.indicators.append({
                'type': 'Authentication Failure',
                'severity': 'High',
                'description': f'SPF check failed: {spf}',
                'details': 'Sender Policy Framework validation failed'
            })
        
        # Check DKIM
        dkim = auth.get('dkim', '').lower()
        if 'fail' in dkim:
            self.suspicion_score += 3
            self.indicators.append({
                'type': 'Authentication Failure',
                'severity': 'High',
                'description': f'DKIM check failed: {dkim}',
                'details': 'DomainKeys Identified Mail validation failed'
            })
        
        # Check DMARC
        dmarc = auth.get('dmarc', '').lower()
        if 'fail' in dmarc:
            self.suspicion_score += 3
            self.indicators.append({
                'type': 'Authentication Failure',
                'severity': 'High',
                'description': f'DMARC check failed: {dmarc}',
                'details': 'Domain-based Message Authentication failed'
            })
    
    def _check_display_name_spoofing(self):
        """Check for mismatched display name and email address"""
        from_header = self.headers.get('From', '')
        
        # Extract display name if present
        display_name_match = re.match(r'^([^<]+)<', from_header)
        if display_name_match:
            display_name = display_name_match.group(1).strip().strip('"')
            email_addr = extract_email_address(from_header)
            
            # Check if display name looks like an email but doesn't match actual email
            if '@' in display_name and display_name != email_addr:
                self.suspicion_score += 4
                self.indicators.append({
                    'type': 'Display Name Spoofing',
                    'severity': 'High',
                    'description': 'Display name contains different email address',
                    'details': f'Display: {display_name}, Actual: {email_addr}'
                })
    
    def _check_suspicious_domains(self):
        """Check for suspicious domain patterns"""
        basic_info = self.header_analysis.get('basic_info', {})
        from_domain = basic_info.get('from_domain', '').lower()
        
        if not from_domain:
            return
        
        suspicious_patterns = [
            r'\.tk$',  # Free TLD
            r'\.ml$',  # Free TLD
            r'\.ga$',  # Free TLD
            r'\.cf$',  # Free TLD
            r'\.gq$',  # Free TLD
            r'\d{5,}',  # Many numbers in domain
            r'-{2,}',   # Multiple consecutive dashes
        ]
        
        for pattern in suspicious_patterns:
            if re.search(pattern, from_domain):
                self.suspicion_score += 2
                self.indicators.append({
                    'type': 'Suspicious Domain',
                    'severity': 'Medium',
                    'description': f'Domain has suspicious pattern: {from_domain}',
                    'details': f'Pattern matched: {pattern}'
                })
                break  # Only flag once
    
    def _check_phishing_keywords(self):
        """Check for common phishing keywords in subject and body"""
        subject = self.headers.get('Subject', '').lower()
        body_lower = self.body.lower()
        
        phishing_keywords = [
            'verify your account',
            'confirm your identity',
            'suspended account',
            'unusual activity',
            'click here immediately',
            'verify your password',
            'update your information',
            'claim your prize',
            'you have won',
            'urgent action required',
            'account will be closed',
            'unauthorized transaction',
            'suspended temporarily'
        ]
        
        found_keywords = []
        for keyword in phishing_keywords:
            if keyword in subject or keyword in body_lower:
                found_keywords.append(keyword)
        
        if found_keywords:
            self.suspicion_score += len(found_keywords) * 2
            self.indicators.append({
                'type': 'Phishing Keywords',
                'severity': 'Medium',
                'description': f'Found {len(found_keywords)} phishing keyword(s)',
                'details': f'Keywords: {", ".join(found_keywords[:3])}{"..." if len(found_keywords) > 3 else ""}'
            })
    
    def _check_urgent_language(self):
        """Check for urgency tactics"""
        subject = self.headers.get('Subject', '').lower()
        body_lower = self.body.lower()
        
        urgent_patterns = [
            r'urgent',
            r'immediate',
            r'act now',
            r'within \d+ hours',
            r'expires (today|tonight|soon)',
            r'last chance',
            r'limited time'
        ]
        
        found_urgent = []
        for pattern in urgent_patterns:
            if re.search(pattern, subject) or re.search(pattern, body_lower):
                found_urgent.append(pattern)
        
        if found_urgent:
            self.suspicion_score += 1
            self.indicators.append({
                'type': 'Urgency Tactics',
                'severity': 'Low',
                'description': 'Email uses urgency/pressure tactics',
                'details': f'Found {len(found_urgent)} urgent pattern(s)'
            })
    
    def _check_lookalike_domains(self):
        """Check for lookalike/homograph domains"""
        basic_info = self.header_analysis.get('basic_info', {})
        from_domain = basic_info.get('from_domain', '').lower()
        
        # Common legitimate domains to check against
        legitimate_domains = [
            'google.com', 'microsoft.com', 'apple.com', 'amazon.com',
            'paypal.com', 'facebook.com', 'twitter.com', 'linkedin.com',
            'instagram.com', 'netflix.com', 'bank.com', 'chase.com'
        ]
        
        # Check for common substitutions
        substitutions = {
            'o': '0', '0': 'o',
            'l': '1', '1': 'l',
            'i': '1', '1': 'i',
        }
        
        for legit_domain in legitimate_domains:
            if legit_domain in from_domain and from_domain != legit_domain:
                # Check if it's a subdomain or lookalike
                if not from_domain.endswith('.' + legit_domain):
                    self.suspicion_score += 5
                    self.indicators.append({
                        'type': 'Lookalike Domain',
                        'severity': 'Critical',
                        'description': f'Domain mimics legitimate domain: {legit_domain}',
                        'details': f'Actual domain: {from_domain}'
                    })
                    break
    
    def _check_mismatched_urls(self):
        """Check for mismatched URLs in body"""
        # Extract URLs from body
        url_pattern = r'https?://[^\s<>"\']+'
        urls = re.findall(url_pattern, self.body)
        
        # Also check for display text that looks like URL
        link_pattern = r'\[([^\]]+)\]\(([^\)]+)\)'
        html_link_pattern = r'<a[^>]+href=["\']([^"\']+)["\'][^>]*>([^<]+)</a>'
        
        mismatched = 0
        for url_match in re.finditer(link_pattern, self.body):
            display = url_match.group(1)
            actual = url_match.group(2)
            if 'http' in display and display != actual:
                mismatched += 1
        
        if mismatched > 0:
            self.suspicion_score += mismatched * 2
            self.indicators.append({
                'type': 'Mismatched URLs',
                'severity': 'High',
                'description': f'Found {mismatched} link(s) with mismatched display text',
                'details': 'Display text shows different URL than actual link'
            })
    
    def _calculate_risk_level(self):
        """Calculate overall risk level based on suspicion score"""
        if self.suspicion_score == 0:
            return 'Safe'
        elif self.suspicion_score <= 3:
            return 'Low'
        elif self.suspicion_score <= 7:
            return 'Medium'
        elif self.suspicion_score <= 12:
            return 'High'
        else:
            return 'Critical'
    
    def print_detection_results(self):
        """Print formatted detection results"""
        from .utils import print_header, Colors, print_success, print_warning, print_error
        
        print_header("SPOOFING DETECTION RESULTS")
        
        results = self.detect_spoofing()
        
        # Print risk level with color
        risk = results['risk_level']
        if risk == 'Safe':
            print_success(f"Risk Level: {risk}")
        elif risk in ['Low', 'Medium']:
            print_warning(f"Risk Level: {risk}")
        else:
            print_error(f"Risk Level: {risk}")
        
        print(f"\nSuspicion Score: {results['suspicion_score']}")
        print(f"Indicators Found: {results['total_indicators']}\n")
        
        # Print each indicator
        if results['indicators']:
            print(f"{Colors.BOLD}Detected Issues:{Colors.ENDC}\n")
            for i, indicator in enumerate(results['indicators'], 1):
                severity = indicator['severity']
                color = Colors.RED if severity == 'Critical' else (
                    Colors.YELLOW if severity in ['High', 'Medium'] else Colors.CYAN
                )
                
                print(f"{color}{i}. [{indicator['severity']}] {indicator['type']}{Colors.ENDC}")
                print(f"   {indicator['description']}")
                print(f"   Details: {indicator['details']}\n")
        else:
            print_success("No spoofing indicators detected!")
