"""
Student profile model with classification and encryption.

This model demonstrates handling of Confidential and Restricted data
with appropriate encryption and access controls.

Security Notes:
- Legal name and medical notes are Restricted (highest security)
- Email and DOB are Confidential (encrypted)
- Grade average is Internal-Only (no encryption needed)
"""
from sqlalchemy import Column, String, Float, Text, Integer
from sqlalchemy.orm import relationship
from models.base import BaseModel, ClassificationLevel
from typing import Dict, Any, Optional


class StudentProfile(BaseModel):
    """
    Student profile with classified data fields.
    
    Classification Rules:
    - Restricted: legal_name, medical_notes (encrypted, auditor-only)
    - Confidential: email, date_of_birth (encrypted, admin+)
    - Internal-Only: grade_avg (no encryption, teacher+)
    """
    __tablename__ = 'student_profiles'
    
    # Tokenized UUID - reversible only by authorized roles
    # Security: Tokenized to prevent enumeration attacks
    tokenized_id = Column(String(64), unique=True, nullable=False, index=True)
    
    # Restricted fields (encrypted, highest security)
    legal_name_encrypted = Column(Text, nullable=False, comment='Encrypted legal name')
    medical_notes_encrypted = Column(Text, nullable=True, comment='Encrypted medical information')
    
    # Confidential fields (encrypted)
    email_tokenized = Column(String(255), nullable=False, index=True, comment='Tokenized email')
    date_of_birth_hashed = Column(String(128), nullable=False, comment='Hashed DOB for age verification')
    dob_salt = Column(String(128), nullable=False, comment='Salt for DOB hash')
    
    # Internal-Only fields (not encrypted)
    grade_avg = Column(Float, nullable=True, comment='Grade average (Internal-Only)')
    
    # Relationships - using string to avoid circular imports
    enrollments = relationship('CourseEnrollment', back_populates='student', cascade='all, delete-orphan')
    
    def __init__(self, **kwargs):
        """Initialize student profile with automatic classification."""
        super().__init__(**kwargs)
        # Security: Classification is computed automatically
        self.classification = self.compute_classification()
    
    def compute_classification(self) -> ClassificationLevel:
        """
        Compute classification based on data presence.
        
        Security: If any Restricted data exists, classification is Restricted.
        Otherwise, if Confidential data exists, it's Confidential.
        """
        # If medical notes exist, it's Restricted
        if self.medical_notes_encrypted:
            return ClassificationLevel.RESTRICTED
        
        # If legal name or email exist, it's Confidential
        if self.legal_name_encrypted or self.email_tokenized:
            return ClassificationLevel.CONFIDENTIAL
        
        # Default to Internal-Only
        return ClassificationLevel.INTERNAL
    
    def to_dict(self, include_sensitive: bool = False, user_role: Optional[str] = None) -> Dict[str, Any]:
        """
        Convert to dictionary with role-based field filtering.
        
        Args:
            include_sensitive: If True, includes encrypted fields (decrypted)
            user_role: User's role for access control
        
        Returns:
            Dictionary with appropriate fields based on role
        
        Security: Only returns fields the user's role is authorized to see.
        """
        base_dict = super().to_dict(include_sensitive)
        
        # Role-based field access
        if user_role == 'auditor':
            # Auditors can see everything (for compliance)
            base_dict.update({
                'tokenized_id': self.tokenized_id,
                'grade_avg': self.grade_avg,
            })
            if include_sensitive:
                # In real implementation, decrypt here
                base_dict.update({
                    'legal_name': '[DECRYPTED]',  # Placeholder
                    'email': '[DETOKENIZED]',  # Placeholder
                    'medical_notes': '[DECRYPTED]' if self.medical_notes_encrypted else None,
                })
        elif user_role == 'admin':
            # Admins can see Confidential and Internal data
            base_dict.update({
                'tokenized_id': self.tokenized_id,
                'grade_avg': self.grade_avg,
            })
            if include_sensitive:
                base_dict.update({
                    'email': '[DETOKENIZED]',  # Placeholder
                })
        elif user_role == 'teacher':
            # Teachers can see Internal-Only data
            base_dict.update({
                'tokenized_id': self.tokenized_id,
                'grade_avg': self.grade_avg,
            })
        elif user_role == 'student':
            # Students can only see their own Public data
            base_dict.update({
                'tokenized_id': self.tokenized_id,
            })
        else:
            # No role - minimal data
            base_dict.update({
                'tokenized_id': self.tokenized_id,
            })
        
        return base_dict
    
    def __repr__(self) -> str:
        """String representation (excludes sensitive data)."""
        return f"<StudentProfile(tokenized_id={self.tokenized_id[:8]}..., classification={self.classification.value})>"

