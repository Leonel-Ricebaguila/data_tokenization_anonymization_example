"""
Encryption utilities for data protection.

This module provides AES-256-GCM encryption for data at rest.
GCM mode provides authenticated encryption, ensuring both confidentiality
and integrity of encrypted data.

Security Notes:
- AES-256-GCM is recommended by NIST for data encryption
- Each encryption operation uses a unique IV (nonce) for security
- Keys should be rotated every 90 days in production
- Never log encryption keys or plaintext data
"""
import base64
import os
from typing import Optional
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend


class EncryptionService:
    """
    Service for encrypting and decrypting sensitive data.
    
    Uses AES-256-GCM (Galois/Counter Mode) which provides:
    - Confidentiality: Data cannot be read without the key
    - Integrity: Any tampering is detected
    - Authentication: Verifies the data origin
    """
    
    def __init__(self, key: Optional[bytes] = None):
        """
        Initialize encryption service with a key.
        
        Args:
            key: 32-byte encryption key. If None, generates a new key.
                 In production, this should come from a key management service.
        
        Security: The key must be kept secret and never logged or exposed.
        """
        if key is None:
            # Security: Generate cryptographically secure random key
            key = os.urandom(32)
        elif len(key) != 32:
            raise ValueError("Encryption key must be exactly 32 bytes (256 bits)")
        
        self.key = key
        self.cipher = AESGCM(key)
    
    def encrypt(self, plaintext: str) -> str:
        """
        Encrypt plaintext data.
        
        Args:
            plaintext: String data to encrypt
        
        Returns:
            Base64-encoded string containing IV + ciphertext + tag
        
        Security: Each encryption uses a unique IV to prevent pattern analysis.
        """
        if not isinstance(plaintext, str):
            plaintext = str(plaintext)
        
        # Security: Generate unique IV (nonce) for each encryption
        # GCM requires 12-byte nonce for optimal security
        nonce = os.urandom(12)
        
        # Encrypt with authentication tag
        ciphertext = self.cipher.encrypt(nonce, plaintext.encode('utf-8'), None)
        
        # Combine nonce + ciphertext for storage
        # Format: nonce (12 bytes) + ciphertext + tag (16 bytes)
        encrypted_data = nonce + ciphertext
        
        # Return base64-encoded for safe storage/transmission
        return base64.b64encode(encrypted_data).decode('utf-8')
    
    def decrypt(self, encrypted_data: str) -> str:
        """
        Decrypt encrypted data.
        
        Args:
            encrypted_data: Base64-encoded encrypted string
        
        Returns:
            Decrypted plaintext string
        
        Raises:
            ValueError: If decryption fails (tampering detected or invalid data)
        
        Security: GCM mode automatically detects tampering and raises an error.
        """
        try:
            # Decode from base64
            encrypted_bytes = base64.b64decode(encrypted_data.encode('utf-8'))
            
            # Extract nonce (first 12 bytes) and ciphertext
            nonce = encrypted_bytes[:12]
            ciphertext = encrypted_bytes[12:]
            
            # Decrypt and verify integrity
            plaintext = self.cipher.decrypt(nonce, ciphertext, None)
            
            return plaintext.decode('utf-8')
        except Exception as e:
            # Security: Don't expose decryption errors in detail (timing attacks)
            raise ValueError("Decryption failed: Invalid or tampered data") from e
    
    def hash_for_verification(self, data: str, salt: Optional[bytes] = None) -> tuple[str, bytes]:
        """
        Create a one-way hash for data verification (e.g., age verification).
        
        This is NOT encryption - it's a one-way function. Use when you need
        to verify data without storing the original (e.g., age verification).
        
        Args:
            data: Data to hash
            salt: Optional salt. If None, generates a random salt.
        
        Returns:
            Tuple of (hashed_value, salt) both as base64 strings
        
        Security: Uses HMAC for secure hashing with salt to prevent rainbow tables.
        """
        import hmac
        import hashlib
        
        if salt is None:
            salt = os.urandom(32)
        
        # Security: Use HMAC-SHA256 for secure hashing
        hashed = hmac.new(salt, data.encode('utf-8'), hashlib.sha256).digest()
        
        return base64.b64encode(hashed).decode('utf-8'), salt
    
    def verify_hash(self, data: str, hashed_value: str, salt: bytes) -> bool:
        """
        Verify data against a hash.
        
        Args:
            data: Original data to verify
            hashed_value: Previously computed hash
            salt: Salt used in original hashing
        
        Returns:
            True if data matches the hash, False otherwise
        """
        computed_hash, _ = self.hash_for_verification(data, salt)
        # Security: Use constant-time comparison to prevent timing attacks
        return hmac.compare_digest(computed_hash, hashed_value)


# Global encryption service instance
# In production, initialize with key from secure key management service
_encryption_service: Optional[EncryptionService] = None


def get_encryption_service(key: Optional[bytes] = None) -> EncryptionService:
    """
    Get or create the global encryption service instance.
    
    Args:
        key: Encryption key. If None and service doesn't exist, raises error.
    
    Returns:
        EncryptionService instance
    """
    global _encryption_service
    if _encryption_service is None:
        if key is None:
            raise ValueError("Encryption service not initialized. Provide a key.")
        _encryption_service = EncryptionService(key)
    return _encryption_service


def initialize_encryption(key: bytes):
    """
    Initialize the global encryption service.
    
    Args:
        key: 32-byte encryption key
    """
    global _encryption_service
    _encryption_service = EncryptionService(key)

