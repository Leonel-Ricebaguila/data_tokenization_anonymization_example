"""
Input validation and sanitization utilities.

This module provides security-focused validators to prevent injection attacks,
XSS, and other common vulnerabilities through input validation.

Security Notes:
- All user input must be validated and sanitized
- Use whitelist validation (allow only known good) over blacklist
- Validate on both client and server side (client is for UX, server is for security)
"""
import re
from typing import Optional, List
from email.utils import parseaddr
from wtforms import validators, ValidationError


class SecureEmailValidator:
    """
    Secure email validator with format checking.
    
    Security: Validates email format to prevent injection attacks.
    """
    
    # Email regex pattern (RFC 5322 compliant subset)
    EMAIL_PATTERN = re.compile(
        r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    )
    
    def __call__(self, form, field):
        """Validate email field."""
        email = field.data
        if not email:
            raise ValidationError('Email is required.')
        
        # Security: Check format to prevent injection
        if not self.EMAIL_PATTERN.match(email):
            raise ValidationError('Invalid email format.')
        
        # Additional security: Parse and validate
        name, addr = parseaddr(email)
        if not addr or '@' not in addr:
            raise ValidationError('Invalid email address.')


class ClassificationValidator:
    """
    Validator for data classification levels.
    
    Security: Ensures only valid classification levels are accepted.
    """
    
    VALID_CLASSIFICATIONS = ['public', 'internal', 'confidential', 'restricted']
    
    def __call__(self, form, field):
        """Validate classification field."""
        classification = field.data
        if classification and classification.lower() not in self.VALID_CLASSIFICATIONS:
            raise ValidationError(
                f'Invalid classification. Must be one of: {", ".join(self.VALID_CLASSIFICATIONS)}'
            )


class NoPIIValidator:
    """
    Validator to detect and prevent PII in certain fields.
    
    Security: Prevents accidental PII exposure in fields that shouldn't contain it.
    """
    
    # Patterns that might indicate PII
    PII_PATTERNS = [
        r'\b\d{3}-\d{2}-\d{4}\b',  # SSN pattern
        r'\b\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\b',  # Credit card
        r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',  # Email
        r'\b\d{3}-\d{3}-\d{4}\b',  # Phone number
    ]
    
    def __init__(self, message: Optional[str] = None):
        """
        Initialize validator.
        
        Args:
            message: Custom error message
        """
        self.message = message or 'This field may contain PII and is not allowed.'
    
    def __call__(self, form, field):
        """Validate field doesn't contain PII."""
        value = str(field.data) if field.data else ''
        
        for pattern in self.PII_PATTERNS:
            if re.search(pattern, value, re.IGNORECASE):
                raise ValidationError(self.message)


class SanitizedString:
    """
    String sanitizer to prevent XSS and injection attacks.
    
    Security: Removes potentially dangerous characters and patterns.
    """
    
    # Characters that could be used for injection
    DANGEROUS_CHARS = ['<', '>', '"', "'", '&', '\x00']
    
    # HTML entities mapping
    HTML_ENTITIES = {
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#x27;',
        '&': '&amp;',
    }
    
    @staticmethod
    def sanitize(text: str, allow_html: bool = False) -> str:
        """
        Sanitize string input.
        
        Args:
            text: Input string to sanitize
            allow_html: If True, allows safe HTML (not recommended for user input)
        
        Returns:
            Sanitized string
        
        Security: Escapes HTML entities to prevent XSS attacks.
        """
        if not isinstance(text, str):
            text = str(text)
        
        if allow_html:
            # Security: Even with allow_html, strip script tags
            text = re.sub(r'<script[^>]*>.*?</script>', '', text, flags=re.IGNORECASE | re.DOTALL)
            text = re.sub(r'javascript:', '', text, flags=re.IGNORECASE)
            return text
        
        # Security: Escape HTML entities
        for char, entity in SanitizedString.HTML_ENTITIES.items():
            text = text.replace(char, entity)
        
        return text
    
    @staticmethod
    def validate_length(text: str, min_length: int = 0, max_length: int = 1000) -> str:
        """
        Validate and truncate string length.
        
        Args:
            text: Input string
            min_length: Minimum allowed length
            max_length: Maximum allowed length
        
        Returns:
            Validated/truncated string
        
        Raises:
            ValueError: If text is shorter than min_length
        """
        if len(text) < min_length:
            raise ValueError(f'Text must be at least {min_length} characters.')
        
        if len(text) > max_length:
            # Security: Truncate to prevent DoS through large inputs
            return text[:max_length]
        
        return text


class FileValidator:
    """
    Validator for secure file uploads.
    
    Security: Validates file type, size, and content to prevent malicious uploads.
    """
    
    def __init__(self, allowed_extensions: List[str], max_size: int):
        """
        Initialize file validator.
        
        Args:
            allowed_extensions: List of allowed file extensions (e.g., ['pdf', 'txt'])
            max_size: Maximum file size in bytes
        """
        self.allowed_extensions = [ext.lower() for ext in allowed_extensions]
        self.max_size = max_size
    
    def validate(self, filename: str, file_content: bytes) -> tuple[bool, Optional[str]]:
        """
        Validate uploaded file.
        
        Args:
            filename: Original filename
            file_content: File content as bytes
        
        Returns:
            Tuple of (is_valid, error_message)
        
        Security: Validates extension, size, and checks for suspicious content.
        """
        # Check extension
        if '.' not in filename:
            return False, 'File must have an extension.'
        
        ext = filename.rsplit('.', 1)[1].lower()
        if ext not in self.allowed_extensions:
            return False, f'File type .{ext} is not allowed.'
        
        # Check size
        if len(file_content) > self.max_size:
            return False, f'File size exceeds maximum of {self.max_size / (1024*1024):.1f}MB.'
        
        # Security: Check for suspicious content patterns
        # In production, use actual virus scanning service
        suspicious_patterns = [
            b'<script',
            b'javascript:',
            b'<?php',
            b'<%',
        ]
        
        content_lower = file_content.lower()
        for pattern in suspicious_patterns:
            if pattern in content_lower:
                return False, 'File contains potentially malicious content.'
        
        return True, None

