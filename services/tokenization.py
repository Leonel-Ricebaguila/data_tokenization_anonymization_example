"""
Tokenization service for reversible data tokenization.

This service provides deterministic tokenization for unique identifiers
and format-preserving tokenization for structured data like emails.

Security Notes:
- Tokens are deterministic (same input = same token) for referential integrity
- Token-to-original mapping is stored in secure vault with audit logging
- Only authorized roles (auditor) can reverse tokens
- Format-preserving tokenization maintains data structure for testing
"""
import hashlib
import hmac
import base64
import re
from typing import Optional, Dict, Tuple
from datetime import datetime
from sqlalchemy import Column, String, Text, DateTime, Integer
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from sqlalchemy import create_engine

# Base for token vault models
TokenVaultBase = declarative_base()


class TokenMapping(TokenVaultBase):
    """
    Token vault model for storing token-to-original mappings.
    
    Security: This table should be in a separate, highly secured database
    with additional encryption and access controls.
    """
    __tablename__ = 'token_vault'
    
    id = Column(Integer, primary_key=True)
    token = Column(String(255), unique=True, nullable=False, index=True)
    original_value = Column(Text, nullable=False)  # Encrypted in production
    token_type = Column(String(50), nullable=False)  # 'uuid', 'email', etc.
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    last_accessed = Column(DateTime, nullable=True)
    access_count = Column(Integer, default=0)
    # Security: Track who accessed tokens for audit
    accessed_by = Column(Text, nullable=True)  # JSON array of user IDs


class TokenizationService:
    """
    Service for creating and reversing tokens.
    
    Security: Tokens are deterministic but cannot be reversed without vault access.
    """
    
    def __init__(self, vault_key: bytes, db_session=None):
        """
        Initialize tokenization service.
        
        Args:
            vault_key: 32-byte key for token generation
            db_session: Database session for token vault
        """
        if len(vault_key) != 32:
            raise ValueError("Vault key must be exactly 32 bytes")
        
        self.vault_key = vault_key
        self.db_session = db_session
        self.token_prefix = 'tk_'
    
    def _generate_deterministic_token(self, value: str, token_type: str = 'default') -> str:
        """
        Generate deterministic token from value.
        
        Args:
            value: Original value to tokenize
            token_type: Type of token (affects format)
        
        Returns:
            Deterministic token string
        
        Security: Uses HMAC for deterministic but secure token generation.
        """
        # Security: Use HMAC for deterministic token generation
        # Same input always produces same token (for referential integrity)
        hmac_obj = hmac.new(
            self.vault_key,
            f"{token_type}:{value}".encode('utf-8'),
            hashlib.sha256
        )
        token_hash = hmac_obj.digest()
        
        # Convert to base64url for safe storage
        token = base64.urlsafe_b64encode(token_hash[:16]).decode('utf-8').rstrip('=')
        
        return f"{self.token_prefix}{token}"
    
    def tokenize_uuid(self, uuid_value: str) -> str:
        """
        Tokenize a UUID value.
        
        Args:
            uuid_value: UUID string to tokenize
        
        Returns:
            Tokenized UUID
        """
        token = self._generate_deterministic_token(uuid_value, 'uuid')
        
        # Store mapping in vault
        if self.db_session:
            mapping = TokenMapping(
                token=token,
                original_value=uuid_value,  # In production, encrypt this
                token_type='uuid'
            )
            self.db_session.add(mapping)
            self.db_session.commit()
        
        return token
    
    def tokenize_email(self, email: str) -> str:
        """
        Format-preserving email tokenization.
        
        Example: student123@school.edu → tk_4f8a9b@tokenized.edu
        
        Args:
            email: Email address to tokenize
        
        Returns:
            Format-preserving tokenized email
        
        Security: Maintains email format for testing while protecting real addresses.
        """
        # Extract local and domain parts
        if '@' not in email:
            raise ValueError("Invalid email format")
        
        local_part, domain = email.split('@', 1)
        
        # Tokenize local part
        local_token = self._generate_deterministic_token(local_part, 'email_local')
        # Use shorter token for format preservation
        local_token = local_token[:12].replace('_', '')
        
        # Tokenize domain (or use placeholder)
        domain_token = 'tokenized.edu'  # Format-preserving domain
        
        tokenized_email = f"{local_token}@{domain_token}"
        
        # Store mapping in vault
        if self.db_session:
            mapping = TokenMapping(
                token=tokenized_email,
                original_value=email,  # In production, encrypt this
                token_type='email'
            )
            self.db_session.add(mapping)
            self.db_session.commit()
        
        return tokenized_email
    
    def detokenize(self, token: str, user_role: str = None) -> Optional[str]:
        """
        Reverse tokenization (only for authorized roles).
        
        Args:
            token: Token to reverse
            user_role: Role of user requesting detokenization
        
        Returns:
            Original value if authorized, None otherwise
        
        Security: Only auditors can reverse tokens.
        """
        # Security: Only auditors can reverse tokens
        if user_role != 'auditor':
            raise PermissionError("Only auditors can reverse tokens")
        
        if not self.db_session:
            raise ValueError("Database session required for detokenization")
        
        # Look up in vault
        mapping = self.db_session.query(TokenMapping).filter_by(token=token).first()
        
        if not mapping:
            return None
        
        # Update access tracking
        mapping.last_accessed = datetime.utcnow()
        mapping.access_count += 1
        if user_role:
            # Track who accessed (for audit)
            accessed_by = []
            if mapping.accessed_by:
                import json
                accessed_by = json.loads(mapping.accessed_by)
            # In real implementation, add user ID
            mapping.accessed_by = json.dumps(accessed_by)
        
        self.db_session.commit()
        
        return mapping.original_value
    
    def get_token_info(self, token: str) -> Optional[Dict]:
        """
        Get token metadata without revealing original value.
        
        Args:
            token: Token to query
        
        Returns:
            Dictionary with token metadata (no original value)
        """
        if not self.db_session:
            return None
        
        mapping = self.db_session.query(TokenMapping).filter_by(token=token).first()
        
        if not mapping:
            return None
        
        return {
            'token': mapping.token,
            'token_type': mapping.token_type,
            'created_at': mapping.created_at.isoformat() if mapping.created_at else None,
            'last_accessed': mapping.last_accessed.isoformat() if mapping.last_accessed else None,
            'access_count': mapping.access_count,
        }


# Global service instance
_tokenization_service: Optional[TokenizationService] = None


def get_tokenization_service(vault_key: Optional[bytes] = None, db_session=None) -> TokenizationService:
    """Get or create tokenization service."""
    global _tokenization_service
    if _tokenization_service is None:
        if vault_key is None:
            raise ValueError("Tokenization service not initialized. Provide vault_key.")
        _tokenization_service = TokenizationService(vault_key, db_session)
    return _tokenization_service

