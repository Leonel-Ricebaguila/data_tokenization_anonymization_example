"""
User model for authentication and authorization.

This model implements RBAC with 4 roles: student, teacher, admin, auditor.

Security Notes:
- Passwords are hashed with bcrypt (cost factor 12)
- User roles determine data access permissions
- All user actions are logged for audit
"""
from sqlalchemy import Column, String, Boolean, DateTime, Enum
from sqlalchemy.orm import relationship
import enum
import bcrypt
from datetime import datetime
from flask_login import UserMixin
from models.base import BaseModel, ClassificationLevel


class UserRole(enum.Enum):
    """User roles with hierarchical permissions."""
    STUDENT = 'student'
    TEACHER = 'teacher'
    ADMIN = 'admin'
    AUDITOR = 'auditor'


class User(BaseModel, UserMixin):
    """
    User model for authentication and authorization.
    
    Security: Passwords are hashed, never stored in plaintext.
    """
    __tablename__ = 'users'
    
    username = Column(String(80), unique=True, nullable=False, index=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    
    # Role-based access control
    role = Column(Enum(UserRole), nullable=False, default=UserRole.STUDENT)
    
    # Account status
    is_active = Column(Boolean, default=True, nullable=False)
    is_verified = Column(Boolean, default=False, nullable=False)
    
    # GDPR consent tracking
    consent_given = Column(Boolean, default=False, nullable=False)
    consent_date = Column(DateTime, nullable=True)
    consent_version = Column(String(50), nullable=True)  # Track consent policy version
    
    # Security tracking
    last_login = Column(DateTime, nullable=True)
    failed_login_attempts = Column(String(10), default='0', nullable=False)
    account_locked_until = Column(DateTime, nullable=True)
    
    def __init__(self, **kwargs):
        """Initialize user with Internal-Only classification."""
        super().__init__(**kwargs)
        self.classification = ClassificationLevel.INTERNAL
    
    def set_password(self, password: str):
        """
        Hash and set password.
        
        Args:
            password: Plaintext password
        
        Security: Uses bcrypt with cost factor 12 for password hashing.
        """
        # Security: bcrypt automatically generates salt and hashes password
        # Cost factor 12 balances security and performance
        self.password_hash = bcrypt.hashpw(
            password.encode('utf-8'),
            bcrypt.gensalt(rounds=12)
        ).decode('utf-8')
    
    def check_password(self, password: str) -> bool:
        """
        Verify password.
        
        Args:
            password: Plaintext password to verify
        
        Returns:
            True if password matches, False otherwise
        
        Security: Uses constant-time comparison to prevent timing attacks.
        """
        try:
            return bcrypt.checkpw(
                password.encode('utf-8'),
                self.password_hash.encode('utf-8')
            )
        except Exception:
            return False
    
    def has_role(self, required_role: str) -> bool:
        """
        Check if user has required role or higher.
        
        Args:
            required_role: Required role name
        
        Returns:
            True if user has required role or higher
        
        Security: Role hierarchy: student < teacher < admin < auditor
        """
        role_hierarchy = {
            'student': 1,
            'teacher': 2,
            'admin': 3,
            'auditor': 4
        }
        
        user_level = role_hierarchy.get(self.role.value, 0)
        required_level = role_hierarchy.get(required_role, 0)
        
        return user_level >= required_level
    
    def can_access_classification(self, classification: ClassificationLevel) -> bool:
        """
        Check if user can access data with given classification.
        
        Args:
            classification: Data classification level
        
        Returns:
            True if access is allowed
        """
        from services.classification import get_classification_service
        classification_service = get_classification_service()
        return classification_service.can_access(self.role.value, classification)
    
    def to_dict(self, include_sensitive: bool = False) -> dict:
        """Convert to dictionary (excludes password)."""
        base_dict = super().to_dict(include_sensitive)
        base_dict.update({
            'id': self.id,
            'username': self.username,
            'email': self.email,
            'role': self.role.value if self.role else None,
            'is_active': self.is_active,
            'is_verified': self.is_verified,
            'consent_given': self.consent_given,
            'last_login': self.last_login.isoformat() if self.last_login else None,
        })
        # Security: Never include password hash
        return base_dict
    
    def __repr__(self) -> str:
        """String representation."""
        return f"<User(username={self.username}, role={self.role.value})>"

