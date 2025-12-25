"""
=============================================================================
UTILS.PY - HELPER FUNCTIONS
=============================================================================

This file contains simple helper functions used by other modules.
Think of it as a toolbox with useful tools!

What's inside:
- Color codes for pretty terminal output
- Functions to print colored messages
- Email address extraction
- Date/time handling
- File operations

Everything here is simple and easy to understand!
=============================================================================
"""

import re  # For pattern matching (like finding email addresses)
from datetime import datetime  # For working with dates and times
from email.utils import parsedate_to_datetime  # Convert email dates
import os  # For file and folder operations


# ============================================================================
# COLORS - Make terminal output pretty!
# ============================================================================

class Colors:
    """
    Color codes for terminal text
    
    These are special codes that make text appear in different colors
    in the terminal/command prompt.
    """
    HEADER = '\033[95m'     # Purple/pink - for headers
    BLUE = '\033[94m'       # Blue - for info
    CYAN = '\033[96m'       # Light blue - for highlights
    GREEN = '\033[92m'      # Green - for success messages
    YELLOW = '\033[93m'     # Yellow - for warnings
    RED = '\033[91m'        # Red - for errors
    ENDC = '\033[0m'        # End color - back to normal
    BOLD = '\033[1m'        # Make text bold
    UNDERLINE = '\033[4m'   # Underline text


# ============================================================================
# PRINTING FUNCTIONS - Show messages in colors
# ============================================================================

def print_header(text):
    """
    Print a big fancy header
    
    Example: 
        print_header("ANALYSIS RESULTS")
    Shows:
        ==================================================
                    ANALYSIS RESULTS
        ==================================================
    """
    print(f"\n{Colors.HEADER}{Colors.BOLD}{'='*70}{Colors.ENDC}")
    print(f"{Colors.HEADER}{Colors.BOLD}{text.center(70)}{Colors.ENDC}")
    print(f"{Colors.HEADER}{Colors.BOLD}{'='*70}{Colors.ENDC}\n")


def print_success(text):
    """Print green success message with checkmark"""
    print(f"{Colors.GREEN}✓ {text}{Colors.ENDC}")


def print_warning(text):
    """Print yellow warning message"""
    print(f"{Colors.YELLOW}⚠ {text}{Colors.ENDC}")


def print_error(text):
    """Print red error message with X"""
    print(f"{Colors.RED}✗ {text}{Colors.ENDC}")


def print_info(text):
    """Print blue info message"""
    print(f"{Colors.BLUE}ℹ {text}{Colors.ENDC}")


# ============================================================================
# EMAIL FUNCTIONS - Work with email addresses
# ============================================================================

def extract_email_address(email_string):
    """
    Get just the email address from text
    
    Example:
        Input: "John Doe <john@example.com>"
        Output: "john@example.com"
        
    Args:
        email_string: Text that might contain an email
        
    Returns:
        Just the email address part
    """
    # If there's nothing to work with, return empty
    if not email_string:
        return ""
    
    # Look for email inside angle brackets < >
    # Pattern: <something@something.com>
    match = re.search(r'<([^>]+)>', email_string)
    if match:
        return match.group(1).strip()  # Get what's inside < >
    
    # If no brackets, look for email pattern anywhere
    # Pattern: word@word.word
    match = re.search(r'[\w\.-]+@[\w\.-]+\.\w+', email_string)
    if match:
        return match.group(0).strip()
    
    # If we can't find an email, just return the original text
    return email_string.strip()


def extract_domain(email):
    """
    Get just the domain part from an email
    
    Example:
        Input: "john@example.com"
        Output: "example.com"
    
    Args:
        email: Email address
        
    Returns:
        Domain name (the part after @)
    """
    # Check if there's an @ symbol
    if '@' in email:
        # Split at @ and get the second part
        parts = email.split('@')
        return parts[1].strip()
    
    # No @ found, return empty
    return ""


def validate_email_format(email):
    """
    Check if text looks like a valid email
    
    Example:
        "john@example.com" → True ✓
        "not an email" → False ✗
        
    Args:
        email: Text to check
        
    Returns:
        True if it looks like an email, False if not
    """
    # Pattern: word@word.word
    pattern = r'^[\w\.-]+@[\w\.-]+\.\w+$'
    
    # Check if email matches the pattern
    if re.match(pattern, email):
        return True
    else:
        return False


# ============================================================================
# DATE/TIME FUNCTIONS - Work with dates
# ============================================================================

def parse_email_date(date_string):
    """
    Convert email date string to Python datetime object
    
    Emails have weird date formats like "Thu, 21 Dec 2025 10:30:00 +0000"
    This function converts that to a normal Python date we can work with.
    
    Args:
        date_string: Date from email header
        
    Returns:
        datetime object (or None if it fails)
    """
    # If there's no date, return None
    if not date_string:
        return None
    
    try:
        # Use special email date parser
        return parsedate_to_datetime(date_string)
    except:
        # If parsing fails, return None
        return None


def format_datetime(dt):
    """
    Convert datetime to readable string
    
    Example:
        datetime object → "2025-12-22 14:30:00"
        
    Args:
        dt: datetime object
        
    Returns:
        Nice formatted string like "2025-12-22 14:30:00"
    """
    if dt is None:
        return ""
    
    # Format: Year-Month-Day Hour:Minute:Second
    return dt.strftime("%Y-%m-%d %H:%M:%S")


# ============================================================================
# FILE FUNCTIONS - Work with files
# ============================================================================

def sanitize_filename(filename):
    """
    Make filename safe for saving
    
    Removes dangerous characters that could cause problems
    like / \ : * ? " < > |
    
    Args:
        filename: Original filename
        
    Returns:
        Safe filename
    """
    # Replace dangerous characters with underscore
    safe_name = re.sub(r'[/\\:*?"<>|]', '_', filename)
    
    # If name is too long, shorten it
    if len(safe_name) > 200:
        # Keep first 200 characters
        name, extension = os.path.splitext(safe_name)
        safe_name = name[:200-len(extension)] + extension
    
    return safe_name


def format_file_size(size_bytes):
    """
    Convert bytes to human-readable size
    
    Example:
        1024 → "1.00 KB"
        1048576 → "1.00 MB"
        
    Args:
        size_bytes: Size in bytes (number)
        
    Returns:
        String like "1.5 MB"
    """
    # Try each unit from smallest to largest
    for unit in ['B', 'KB', 'MB', 'GB']:
        if size_bytes < 1024.0:
            return f"{size_bytes:.2f} {unit}"
        size_bytes = size_bytes / 1024.0
    
    # If huge, use TB
    return f"{size_bytes:.2f} TB"


def create_directory(path):
    """
    Create a folder/directory
    
    If folder already exists, that's OK - don't give error
    
    Args:
        path: Path to folder to create
        
    Returns:
        True if successful, False if error
    """
    try:
        # exist_ok=True means "don't error if already exists"
        os.makedirs(path, exist_ok=True)
        return True
    except:
        return False


def get_file_extension(filename):
    """
    Get file extension
    
    Example:
        "document.pdf" → "pdf"
        "photo.jpg" → "jpg"
        
    Args:
        filename: Name of file
        
    Returns:
        Extension without the dot
    """
    # Split at the last dot
    name, extension = os.path.splitext(filename)
    
    # Remove the dot and make lowercase
    extension = extension.lstrip('.').lower()
    
    return extension


def is_suspicious_extension(filename):
    """
    Check if file has dangerous extension
    
    Some file types can contain viruses or malware.
    This checks if the file is one of those types.
    
    Args:
        filename: Name of file
        
    Returns:
        True if file type is dangerous, False if safe
    """
    # List of dangerous file extensions
    dangerous_types = [
        'exe',  # Programs
        'bat',  # Batch scripts
        'cmd',  # Command scripts
        'com',  # Old program type
        'vbs',  # Visual Basic scripts
        'js',   # JavaScript
        'jar',  # Java programs
        'scr',  # Screen savers (can hide viruses)
        'msi',  # Installers
        'sh',   # Shell scripts
    ]
    
    # Get the extension
    extension = get_file_extension(filename)
    
    # Check if it's in our dangerous list
    if extension in dangerous_types:
        return True  # Yes, it's dangerous!
    else:
        return False  # No, it's safe


def calculate_file_hash(file_path, algorithm='sha256'):
    """
    Calculate hash of a file (like a fingerprint)
    
    A hash is like a unique fingerprint for a file.
    Same file = same hash. Different file = different hash.
    
    Args:
        file_path: Path to file
        algorithm: 'md5' or 'sha256'
        
    Returns:
        Hash string (like "a3f5d9...")
    """
    import hashlib
    
    # Choose hash algorithm
    if algorithm == 'md5':
        hasher = hashlib.md5()
    else:
        hasher = hashlib.sha256()
    
    try:
        # Read file in chunks (4KB at a time)
        with open(file_path, 'rb') as f:
            while True:
                # Read 4096 bytes
                chunk = f.read(4096)
                
                # If no more data, we're done
                if not chunk:
                    break
                
                # Add chunk to hash
                hasher.update(chunk)
        
        # Return the final hash as hex string
        return hasher.hexdigest()
        
    except:
        return None
