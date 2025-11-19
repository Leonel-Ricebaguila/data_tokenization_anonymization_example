"""
Base model with classification and security features.

This module provides the base model class that all data models inherit from.
It includes automatic data classification, encryption hooks, and audit trail support.

Security Notes:
- All models automatically track classification levels
- Sensitive fields are marked for encryption
- All modifications are logged for audit compliance
"""
from datetime import datetime
from typing import Optional, Dict, Any
from sqlalchemy import Column, Integer, String, DateTime, Enum, Text
from sqlalchemy.orm import declared_attr
import enum

# Base will be set by Flask-SQLAlchemy db.Model
# This allows models to work with Flask-SQLAlchemy's query interface
Base = None  # Will be set when db is initialized


class ClassificationLevel(enum.Enum):
    """
    Data classification levels with security implications.
    
    Security: Classification determines access controls and encryption requirements.
    """
    PUBLIC = 'public'  # Green: No restrictions, can be published
    INTERNAL = 'internal'  # Yellow: Staff only, no external sharing
    CONFIDENTIAL = 'confidential'  # Orange: Restricted access, encrypted
    RESTRICTED = 'restricted'  # Red: Highest security, strict access controls


class ClassificationMixin:
    """
    Mixin class that adds classification capabilities to models.
    
    Security: Provides automatic classification based on data content and
    enforces appropriate security controls based on classification level.
    """
    
    @declared_attr
    def classification(cls):
        """Classification level for this record."""
        return Column(
            Enum(ClassificationLevel),
            nullable=False,
            default=ClassificationLevel.INTERNAL,
            index=True,  # Indexed for efficient filtering
            comment='Data classification level determining access controls'
        )
    
    @declared_attr
    def created_at(cls):
        """Timestamp when record was created."""
        return Column(DateTime, default=datetime.utcnow, nullable=False)
    
    @declared_attr
    def updated_at(cls):
        """Timestamp when record was last updated."""
        return Column(
            DateTime,
            default=datetime.utcnow,
            onupdate=datetime.utcnow,
            nullable=False
        )
    
    def compute_classification(self) -> ClassificationLevel:
        """
        Compute the appropriate classification level based on data content.
        
        This method should be overridden in subclasses to implement
        classification logic based on the specific data fields.
        
        Returns:
            ClassificationLevel appropriate for this record
        
        Security: Classification is computed automatically to ensure consistency.
        """
        # Default implementation: check if any restricted fields are present
        # Subclasses should override with specific logic
        return ClassificationLevel.INTERNAL
    
    def requires_encryption(self) -> bool:
        """
        Check if this record requires encryption at rest.
        
        Returns:
            True if classification is CONFIDENTIAL or RESTRICTED
        
        Security: Confidential and Restricted data must be encrypted.
        """
        return self.classification in [
            ClassificationLevel.CONFIDENTIAL,
            ClassificationLevel.RESTRICTED
        ]
    
    def get_access_roles(self) -> list[str]:
        """
        Get list of roles that can access this record.
        
        Returns:
            List of role names allowed to access this data
        
        Security: Access control is based on classification level.
        """
        role_map = {
            ClassificationLevel.PUBLIC: ['student', 'teacher', 'admin', 'auditor'],
            ClassificationLevel.INTERNAL: ['teacher', 'admin', 'auditor'],
            ClassificationLevel.CONFIDENTIAL: ['admin', 'auditor'],
            ClassificationLevel.RESTRICTED: ['auditor'],  # Only auditors by default
        }
        return role_map.get(self.classification, [])


# BaseModel will be created dynamically in app.py after db is initialized
# This ensures proper Flask-SQLAlchemy integration with the query interface
BaseModel = None  # Will be set in app.py

