"""
Email Parser Module
Handles reading and parsing of MBOX email files
"""

import mailbox
import email
from email.header import decode_header
import quopri
import base64
from .utils import print_info, print_error, print_success


class EmailParser:
    """Parser for MBOX email files"""
    
    def __init__(self, mbox_path):
        """
        Initialize parser with MBOX file path
        
        Args:
            mbox_path: Path to MBOX file
        """
        self.mbox_path = mbox_path
        self.emails = []
        
    def parse_mbox(self):
        """
        Parse MBOX file and extract all emails
        
        Returns:
            List of parsed email dictionaries
        """
        try:
            print_info(f"Opening MBOX file: {self.mbox_path}")
            mbox = mailbox.mbox(self.mbox_path)
            
            count = 0
            for message in mbox:
                email_data = self._parse_single_email(message)
                if email_data:
                    self.emails.append(email_data)
                    count += 1
            
            print_success(f"Successfully parsed {count} emails")
            return self.emails
            
        except FileNotFoundError:
            print_error(f"MBOX file not found: {self.mbox_path}")
            return []
        except Exception as e:
            print_error(f"Error parsing MBOX: {str(e)}")
            return []
    
    def _parse_single_email(self, message):
        """
        Parse a single email message
        
        Args:
            message: email.message.Message object
            
        Returns:
            Dictionary with email data
        """
        try:
            email_data = {
                'headers': {},
                'body': '',
                'body_html': '',
                'attachments': [],
                'raw_message': message
            }
            
            # Extract all headers
            for header in message.keys():
                value = message.get(header, '')
                email_data['headers'][header] = self._decode_header(value)
            
            # Extract body and attachments
            if message.is_multipart():
                for part in message.walk():
                    self._process_email_part(part, email_data)
            else:
                # Simple email with single part
                content_type = message.get_content_type()
                body = self._get_email_body(message)
                
                if content_type == 'text/html':
                    email_data['body_html'] = body
                else:
                    email_data['body'] = body
            
            return email_data
            
        except Exception as e:
            print_error(f"Error parsing email: {str(e)}")
            return None
    
    def _process_email_part(self, part, email_data):
        """
        Process individual part of multipart email
        
        Args:
            part: Email part
            email_data: Dictionary to store extracted data
        """
        content_type = part.get_content_type()
        content_disposition = str(part.get('Content-Disposition', ''))
        
        # Check if it's an attachment
        if 'attachment' in content_disposition:
            filename = part.get_filename()
            if filename:
                email_data['attachments'].append({
                    'filename': self._decode_header(filename),
                    'content_type': content_type,
                    'size': len(part.get_payload(decode=True) or b''),
                    'payload': part.get_payload(decode=True)
                })
        # Handle body parts
        elif content_type == 'text/plain' and not email_data['body']:
            email_data['body'] = self._get_email_body(part)
        elif content_type == 'text/html' and not email_data['body_html']:
            email_data['body_html'] = self._get_email_body(part)
    
    def _get_email_body(self, part):
        """
        Extract and decode email body
        
        Args:
            part: Email part or message
            
        Returns:
            Decoded body text
        """
        try:
            payload = part.get_payload(decode=True)
            if payload is None:
                payload = part.get_payload()
            
            if isinstance(payload, bytes):
                # Try to decode with charset from email
                charset = part.get_content_charset() or 'utf-8'
                try:
                    return payload.decode(charset, errors='ignore')
                except:
                    return payload.decode('utf-8', errors='ignore')
            else:
                return str(payload)
                
        except Exception as e:
            return ""
    
    def _decode_header(self, header_value):
        """
        Decode email header that may be encoded
        
        Args:
            header_value: Header string
            
        Returns:
            Decoded header string
        """
        if not header_value:
            return ""
        
        try:
            decoded_parts = []
            for part, encoding in decode_header(header_value):
                if isinstance(part, bytes):
                    if encoding:
                        try:
                            decoded_parts.append(part.decode(encoding))
                        except:
                            decoded_parts.append(part.decode('utf-8', errors='ignore'))
                    else:
                        decoded_parts.append(part.decode('utf-8', errors='ignore'))
                else:
                    decoded_parts.append(str(part))
            
            return ' '.join(decoded_parts)
        except:
            return str(header_value)
    
    def get_email_count(self):
        """Get number of parsed emails"""
        return len(self.emails)
    
    def get_email_by_index(self, index):
        """
        Get email by index
        
        Args:
            index: Email index (0-based)
            
        Returns:
            Email dictionary or None
        """
        if 0 <= index < len(self.emails):
            return self.emails[index]
        return None
    
    def get_all_emails(self):
        """Get all parsed emails"""
        return self.emails
