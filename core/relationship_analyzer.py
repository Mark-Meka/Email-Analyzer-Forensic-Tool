"""
Relationship Analyzer Module
Maps sender/receiver communication patterns
"""

from collections import defaultdict
from .utils import extract_email_address, parse_email_date


class RelationshipAnalyzer:
    """Analyzes communication relationships between email participants"""
    
    def __init__(self, emails_list):
        """
        Initialize analyzer with list of emails
        
        Args:
            emails_list: List of parsed email dictionaries
        """
        self.emails = emails_list
        self.relationships = defaultdict(lambda: defaultdict(int))
        self.participant_stats = defaultdict(lambda: {'sent': 0, 'received': 0, 'domains': set()})
        self.timeline = []
    
    def analyze_relationships(self):
        """
        Analyze all email relationships
        
        Returns:
            Dictionary with relationship analysis
        """
        for email in self.emails:
            self._process_email(email)
        
        return {
            'total_participants': len(self.participant_stats),
            'relationships': dict(self.relationships),
            'participant_stats': self._format_participant_stats(),
            'top_senders': self._get_top_senders(10),
            'top_receivers': self._get_top_receivers(10),
            'most_active_pairs': self._get_most_active_pairs(10),
            'timeline': sorted(self.timeline, key=lambda x: x['timestamp'] or '')
        }
    
    def _process_email(self, email):
        """Process single email for relationship mapping"""
        headers = email.get('headers', {})
        
        # Extract sender and receivers
        from_header = headers.get('From', '')
        to_header = headers.get('To', '')
        cc_header = headers.get('Cc', '')
        
        sender = extract_email_address(from_header)
        if not sender:
            return
        
        # Parse date
        date_str = headers.get('Date', '')
        date_obj = parse_email_date(date_str)
        
        # Extract all recipients
        recipients = []
        if to_header:
            # Split multiple recipients
            for addr in to_header.split(','):
                recipient = extract_email_address(addr.strip())
                if recipient:
                    recipients.append(recipient)
        
        if cc_header:
            for addr in cc_header.split(','):
                recipient = extract_email_address(addr.strip())
                if recipient:
                    recipients.append(recipient)
        
        # Update participant stats
        self.participant_stats[sender]['sent'] += 1
        
        # Update relationships
        for recipient in recipients:
            self.relationships[sender][recipient] += 1
            self.participant_stats[recipient]['received'] += 1
        
        # Add to timeline
        self.timeline.append({
            'from': sender,
            'to': recipients,
            'subject': headers.get('Subject', ''),
            'timestamp': date_obj,
            'date_str': date_str
        })
    
    def _format_participant_stats(self):
        """Format participant statistics"""
        stats = {}
        for participant, data in self.participant_stats.items():
            stats[participant] = {
                'emails_sent': data['sent'],
                'emails_received': data['received'],
                'total_activity': data['sent'] + data['received']
            }
        return stats
    
    def _get_top_senders(self, n=10):
        """Get top N email senders"""
        senders = [(addr, stats['sent']) for addr, stats in self.participant_stats.items()]
        senders.sort(key=lambda x: x[1], reverse=True)
        return senders[:n]
    
    def _get_top_receivers(self, n=10):
        """Get top N email receivers"""
        receivers = [(addr, stats['received']) for addr, stats in self.participant_stats.items()]
        receivers.sort(key=lambda x: x[1], reverse=True)
        return receivers[:n]
    
    def _get_most_active_pairs(self, n=10):
        """Get most active sender-receiver pairs"""
        pairs = []
        for sender, recipients in self.relationships.items():
            for recipient, count in recipients.items():
                pairs.append((sender, recipient, count))
        
        pairs.sort(key=lambda x: x[2], reverse=True)
        return pairs[:n]
    
    def get_communication_with(self, email_address):
        """
        Get all communications involving a specific email address
        
        Args:
            email_address: Email address to search for
            
        Returns:
            Dictionary with sent and received emails
        """
        sent_to = self.relationships.get(email_address, {})
        received_from = {}
        
        for sender, recipients in self.relationships.items():
            if email_address in recipients:
                received_from[sender] = recipients[email_address]
        
        return {
            'sent_to': dict(sent_to),
            'received_from': received_from,
            'total_sent': sum(sent_to.values()),
            'total_received': sum(received_from.values())
        }
    
    def print_relationship_analysis(self):
        """Print formatted relationship analysis"""
        from .utils import print_header, Colors
        
        analysis = self.analyze_relationships()
        
        print_header("EMAIL RELATIONSHIP ANALYSIS")
        
        print(f"{Colors.BOLD}Total Unique Participants:{Colors.ENDC} {analysis['total_participants']}")
        print(f"{Colors.BOLD}Total Emails Analyzed:{Colors.ENDC} {len(self.emails)}\n")
        
        # Top senders
        print(f"{Colors.CYAN}Top 5 Email Senders:{Colors.ENDC}")
        for i, (sender, count) in enumerate(analysis['top_senders'][:5], 1):
            print(f"  {i}. {sender}: {count} emails sent")
        
        # Top receivers
        print(f"\n{Colors.CYAN}Top 5 Email Receivers:{Colors.ENDC}")
        for i, (receiver, count) in enumerate(analysis['top_receivers'][:5], 1):
            print(f"  {i}. {receiver}: {count} emails received")
        
        # Most active pairs
        print(f"\n{Colors.CYAN}Most Active Communication Pairs:{Colors.ENDC}")
        for i, (sender, receiver, count) in enumerate(analysis['most_active_pairs'][:5], 1):
            print(f"  {i}. {sender} → {receiver}: {count} emails")
    
    def generate_network_data(self):
        """
        Generate network data for visualization
        
        Returns:
            Dictionary with nodes and edges for network graph
        """
        nodes = []
        edges = []
        
        # Create nodes for each participant
        for participant, stats in self.participant_stats.items():
            nodes.append({
                'id': participant,
                'sent': stats['sent'],
                'received': stats['received'],
                'total': stats['sent'] + stats['received']
            })
        
        # Create edges for relationships
        for sender, recipients in self.relationships.items():
            for recipient, count in recipients.items():
                edges.append({
                    'from': sender,
                    'to': recipient,
                    'weight': count
                })
        
        return {
            'nodes': nodes,
            'edges': edges
        }
