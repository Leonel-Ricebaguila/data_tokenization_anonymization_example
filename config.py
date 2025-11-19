"""
Configuration module for GDPR-Compliant Data Protection Platform.

This module handles environment-based configuration with secure key management.
All sensitive configuration values should be loaded from environment variables
to prevent accidental exposure in version control.

Security Note: In production, encryption keys should be rotated every 90 days
and stored in a secure key management service (e.g., AWS KMS, HashiCorp Vault).
"""
import os
from pathlib import Path
from typing import Optional
from dotenv import load_dotenv

# Load environment variables from .env file
# Security: Never commit .env files to version control
load_dotenv()

# Base directory for the application
BASE_DIR = Path(__file__).parent


class Config:
    """
    Base configuration class with security-first defaults.
    
    All configuration values use secure defaults and can be overridden
    via environment variables for different deployment environments.
    """
    
    # Flask Core Configuration
    SECRET_KEY = os.environ.get('SECRET_KEY') or os.urandom(32).hex()
    # Security: SECRET_KEY must be cryptographically random and kept secret
    # In production, generate with: python -c "import secrets; print(secrets.token_hex(32))"
    
    # Database Configuration
    # Security: Use connection pooling and SSL in production
    SQLALCHEMY_DATABASE_URI = os.environ.get('DATABASE_URL') or \
        f"sqlite:///{BASE_DIR / 'school_platform.db'}"
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    SQLALCHEMY_ENGINE_OPTIONS = {
        'pool_pre_ping': True,  # Verify connections before using
        'pool_recycle': 3600,   # Recycle connections after 1 hour
    }
    
    # Session Configuration
    # Security: Server-side session storage with secure cookies
    SESSION_COOKIE_SECURE = True  # Only send over HTTPS
    SESSION_COOKIE_HTTPONLY = True  # Prevent JavaScript access
    SESSION_COOKIE_SAMESITE = 'Lax'  # CSRF protection
    PERMANENT_SESSION_LIFETIME = 900  # 15 minutes timeout
    
    # Encryption Configuration
    # Security: AES-256-GCM provides authenticated encryption
    _encryption_key_env = os.environ.get('ENCRYPTION_KEY')
    if _encryption_key_env:
        # Convert hex string to bytes if provided as hex string
        if isinstance(_encryption_key_env, str) and len(_encryption_key_env) == 64:
            ENCRYPTION_KEY = bytes.fromhex(_encryption_key_env)
        elif isinstance(_encryption_key_env, bytes):
            ENCRYPTION_KEY = _encryption_key_env
        else:
            # If not hex, encode string to bytes (for development)
            ENCRYPTION_KEY = _encryption_key_env.encode('utf-8')[:32].ljust(32, b'0')
    else:
        ENCRYPTION_KEY = os.urandom(32)
    # In production, derive from a key management service
    ENCRYPTION_ALGORITHM = 'AES-256-GCM'
    
    # Tokenization Configuration
    _vault_key_env = os.environ.get('TOKEN_VAULT_KEY')
    if _vault_key_env:
        # Convert hex string to bytes if provided as hex string
        if isinstance(_vault_key_env, str) and len(_vault_key_env) == 64:
            TOKEN_VAULT_KEY = bytes.fromhex(_vault_key_env)
        elif isinstance(_vault_key_env, bytes):
            TOKEN_VAULT_KEY = _vault_key_env
        else:
            # If not hex, encode string to bytes (for development)
            TOKEN_VAULT_KEY = _vault_key_env.encode('utf-8')[:32].ljust(32, b'0')
    else:
        TOKEN_VAULT_KEY = os.urandom(32)
    TOKEN_FORMAT_PREFIX = 'tk_'  # Format-preserving token prefix
    
    # Rate Limiting Configuration
    # Security: Prevent brute force and DoS attacks
    RATELIMIT_STORAGE_URL = os.environ.get('REDIS_URL') or 'memory://'
    RATELIMIT_DEFAULT = "60 per minute"  # General rate limit
    RATELIMIT_AUTH = "10 per minute"  # Stricter for auth endpoints
    
    # Password Hashing Configuration
    # Security: bcrypt cost factor 12 balances security and performance
    BCRYPT_ROUNDS = 12
    
    # GDPR Compliance Configuration
    AUDIT_RETENTION_DAYS = 30  # Data minimization: purge logs after 30 days
    K_ANONYMITY_THRESHOLD = 5  # Minimum group size for k-anonymity
    
    # File Upload Security
    MAX_UPLOAD_SIZE = 16 * 1024 * 1024  # 16MB limit
    ALLOWED_EXTENSIONS = {'txt', 'pdf', 'doc', 'docx', 'csv'}
    UPLOAD_FOLDER = BASE_DIR / 'uploads'
    
    # API Security
    API_KEY_HEADER = 'X-API-Key'
    API_KEYS = {
        # Security: In production, store in secure vault and rotate regularly
        os.environ.get('CLASSIFICATION_API_KEY', 'dev-classification-key-12345'): 'classification_service'
    }
    
    # Presidio Configuration
    PRESIDIO_SUPPORTED_LANGUAGES = ['en']
    
    # Logging Configuration
    LOG_LEVEL = os.environ.get('LOG_LEVEL', 'INFO')
    # Security: Never log PII or sensitive data
    LOG_PII = False  # Set to False to prevent PII in logs


class DevelopmentConfig(Config):
    """Development configuration with relaxed security for local testing."""
    DEBUG = True
    TESTING = False
    # Security: Relaxed for development only
    SESSION_COOKIE_SECURE = False  # Allow HTTP in development
    SQLALCHEMY_DATABASE_URI = os.environ.get('DEV_DATABASE_URL') or \
        f"sqlite:///{BASE_DIR / 'school_platform_dev.db'}"


class ProductionConfig(Config):
    """Production configuration with maximum security settings."""
    DEBUG = False
    TESTING = False
    # Security: All production settings enforce strict security
    SESSION_COOKIE_SECURE = True
    # Force HTTPS in production
    PREFERRED_URL_SCHEME = 'https'
    
    @classmethod
    def validate(cls):
        """Validate production configuration (call before using)."""
        # Security: Require environment variables in production
        if not os.environ.get('SECRET_KEY'):
            raise ValueError("SECRET_KEY must be set in production environment")
        if not os.environ.get('ENCRYPTION_KEY'):
            raise ValueError("ENCRYPTION_KEY must be set in production environment")
        if not os.environ.get('DATABASE_URL'):
            raise ValueError("DATABASE_URL must be set in production environment")


class TestingConfig(Config):
    """Testing configuration for unit and integration tests."""
    TESTING = True
    DEBUG = True
    # Use in-memory database for tests
    SQLALCHEMY_DATABASE_URI = 'sqlite:///:memory:'
    # Disable rate limiting in tests
    RATELIMIT_ENABLED = False
    # Use test keys
    SECRET_KEY = 'test-secret-key-for-testing-only'
    ENCRYPTION_KEY = b'test-encryption-key-32-bytes!!'
    TOKEN_VAULT_KEY = b'test-token-vault-key-32-bytes!!'


# Configuration dictionary for easy access
config = {
    'development': DevelopmentConfig,
    'production': ProductionConfig,
    'testing': TestingConfig,
    'default': DevelopmentConfig
}


def get_config(config_name: Optional[str] = None) -> Config:
    """
    Get configuration class based on environment.
    
    Args:
        config_name: Configuration name ('development', 'production', 'testing')
                    If None, uses FLASK_ENV environment variable or defaults to 'development'
    
    Returns:
        Configuration class instance
    """
    if config_name is None:
        config_name = os.environ.get('FLASK_ENV', 'development')
    
    config_class = config.get(config_name, config['default'])
    
    # Validate production config if being used
    if config_name == 'production':
        config_class.validate()
    
    return config_class()

