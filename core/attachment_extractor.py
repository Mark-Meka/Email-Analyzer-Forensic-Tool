"""
Attachment Extractor Module
Extracts and analyzes email attachments with metadata
"""

import os
import hashlib
from .utils import (
    sanitize_filename, format_file_size, get_file_extension,
    is_suspicious_extension, create_directory, print_info,
    print_success, print_warning, print_error
)


class AttachmentExtractor:
    """Extracts and analyzes email attachments"""
    
    def __init__(self, output_dir='extracted_attachments'):
        """
        Initialize extractor with output directory
        
        Args:
            output_dir: Directory to save extracted attachments
        """
        self.output_dir = output_dir
        self.extracted_attachments = []
    
    def extract_from_email(self, email_data, email_index=0):
        """
        Extract all attachments from an email
        
        Args:
            email_data: Dictionary containing email data
            email_index: Index of email for organizing files
            
        Returns:
            List of extracted attachment metadata
        """
        attachments = email_data.get('attachments', [])
        
        if not attachments:
            return []
        
        # Create directory for this email's attachments
        email_dir = os.path.join(self.output_dir, f'email_{email_index}')
        if not create_directory(email_dir):
            print_error(f"Could not create directory: {email_dir}")
            return []
        
        extracted = []
        
        for i, attachment in enumerate(attachments):
            result = self._extract_single_attachment(attachment, email_dir, i)
            if result:
                extracted.append(result)
                self.extracted_attachments.append(result)
        
        return extracted
    
    def _extract_single_attachment(self, attachment, output_dir, index):
        """
        Extract single attachment and gather metadata
        
        Args:
            attachment: Attachment dictionary from parser
            output_dir: Directory to save to
            index: Attachment index
            
        Returns:
            Metadata dictionary or None
        """
        filename = attachment.get('filename', f'attachment_{index}')
        filename = sanitize_filename(filename)
        filepath = os.path.join(output_dir, filename)
        
        # Handle duplicate filenames
        if os.path.exists(filepath):
            name, ext = os.path.splitext(filename)
            filepath = os.path.join(output_dir, f"{name}_{index}{ext}")
            filename = f"{name}_{index}{ext}"
        
        # Write attachment to file
        payload = attachment.get('payload', b'')
        try:
            with open(filepath, 'wb') as f:
                f.write(payload)
            
            print_success(f"Extracted: {filename}")
            
            # Gather metadata
            metadata = self._gather_metadata(filepath, filename, attachment)
            return metadata
            
        except Exception as e:
            print_error(f"Failed to extract {filename}: {str(e)}")
            return None
    
    def _gather_metadata(self, filepath, filename, attachment_data):
        """
        Gather comprehensive metadata about attachment
        
        Args:
            filepath: Path to saved file
            filename: Name of file
            attachment_data: Original attachment data
            
        Returns:
            Metadata dictionary
        """
        file_size = os.path.getsize(filepath)
        extension = get_file_extension(filename)
        
        # Calculate hashes
        md5_hash = self._calculate_hash(filepath, 'md5')
        sha256_hash = self._calculate_hash(filepath, 'sha256')
        
        # Check if suspicious
        is_suspicious = is_suspicious_extension(filename)
        
        metadata = {
            'filename': filename,
            'filepath': filepath,
            'size_bytes': file_size,
            'size_human': format_file_size(file_size),
            'extension': extension,
            'content_type': attachment_data.get('content_type', 'unknown'),
            'md5': md5_hash,
            'sha256': sha256_hash,
            'is_suspicious': is_suspicious,
            'warning': 'Potentially dangerous file type!' if is_suspicious else None
        }
        
        if is_suspicious:
            print_warning(f"⚠ SUSPICIOUS FILE TYPE: {filename} (.{extension})")
        
        return metadata
    
    def _calculate_hash(self, filepath, algorithm='sha256'):
        """
        Calculate hash of file
        
        Args:
            filepath: Path to file
            algorithm: 'md5' or 'sha256'
            
        Returns:
            Hex string of hash
        """
        if algorithm == 'md5':
            hasher = hashlib.md5()
        else:
            hasher = hashlib.sha256()
        
        try:
            with open(filepath, 'rb') as f:
                for chunk in iter(lambda: f.read(4096), b''):
                    hasher.update(chunk)
            return hasher.hexdigest()
        except:
            return None
    
    def get_all_extracted(self):
        """Get list of all extracted attachments"""
        return self.extracted_attachments
    
    def get_summary(self):
        """
        Get summary of extracted attachments
        
        Returns:
            Dictionary with summary statistics
        """
        total_count = len(self.extracted_attachments)
        total_size = sum(a['size_bytes'] for a in self.extracted_attachments)
        suspicious_count = sum(1 for a in self.extracted_attachments if a['is_suspicious'])
        
        # Count by extension
        extensions = {}
        for attachment in self.extracted_attachments:
            ext = attachment['extension'] or 'no_extension'
            extensions[ext] = extensions.get(ext, 0) + 1
        
        return {
            'total_attachments': total_count,
            'total_size_bytes': total_size,
            'total_size_human': format_file_size(total_size),
            'suspicious_files': suspicious_count,
            'file_types': extensions,
            'output_directory': self.output_dir
        }
    
    def print_attachment_report(self):
        """Print formatted attachment report"""
        from .utils import print_header, Colors
        
        summary = self.get_summary()
        
        print_header("ATTACHMENT EXTRACTION REPORT")
        
        print(f"{Colors.BOLD}Total Attachments:{Colors.ENDC} {summary['total_attachments']}")
        print(f"{Colors.BOLD}Total Size:{Colors.ENDC} {summary['total_size_human']}")
        print(f"{Colors.BOLD}Suspicious Files:{Colors.ENDC} {summary['suspicious_files']}")
        print(f"{Colors.BOLD}Output Directory:{Colors.ENDC} {summary['output_directory']}\n")
        
        if summary['file_types']:
            print(f"{Colors.CYAN}File Types Found:{Colors.ENDC}")
            for ext, count in sorted(summary['file_types'].items(), key=lambda x: x[1], reverse=True):
                print(f"  .{ext}: {count} file(s)")
        
        if self.extracted_attachments:
            print(f"\n{Colors.CYAN}Extracted Files:{Colors.ENDC}")
            for i, attachment in enumerate(self.extracted_attachments, 1):
                suspicious_mark = " ⚠" if attachment['is_suspicious'] else ""
                print(f"\n  {i}. {attachment['filename']}{suspicious_mark}")
                print(f"     Size: {attachment['size_human']}")
                print(f"     Type: {attachment['content_type']}")
                print(f"     MD5: {attachment['md5']}")
                print(f"     SHA256: {attachment['sha256']}")
