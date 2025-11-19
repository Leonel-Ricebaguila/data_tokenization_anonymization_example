"""
Staff record model with classification and encryption.

This model demonstrates handling of Internal-Only and Confidential data
for staff members.

Security Notes:
- Salary is Confidential (encrypted, admin+)
- Performance reviews are Restricted (encrypted, auditor-only)
- Employee ID is tokenized
"""
from sqlalchemy import Column, String, Text, Float
from models.base import BaseModel, ClassificationLevel
from typing import Dict, Any, Optional


class StaffRecord(BaseModel):
    """
    Staff record with classified data fields.
    
    Classification Rules:
    - Restricted: performance_reviews (encrypted, auditor-only)
    - Confidential: salary (encrypted, admin+)
    - Internal-Only: employee_id, department (no encryption, teacher+)
    """
    __tablename__ = 'staff_records'
    
    # Tokenized employee ID
    employee_id_tokenized = Column(String(64), unique=True, nullable=False, index=True)
    
    # Internal-Only fields
    department = Column(String(100), nullable=False, comment='Department name (Internal-Only)')
    position = Column(String(100), nullable=False, comment='Job position (Internal-Only)')
    
    # Confidential fields (encrypted)
    salary_encrypted = Column(Text, nullable=True, comment='Encrypted salary information')
    
    # Restricted fields (encrypted)
    performance_reviews_encrypted = Column(Text, nullable=True, comment='Encrypted performance reviews')
    
    def __init__(self, **kwargs):
        """Initialize staff record with automatic classification."""
        super().__init__(**kwargs)
        self.classification = self.compute_classification()
    
    def compute_classification(self) -> ClassificationLevel:
        """
        Compute classification based on data presence.
        
        Security: If Restricted data exists, classification is Restricted.
        Otherwise, if Confidential data exists, it's Confidential.
        """
        if self.performance_reviews_encrypted:
            return ClassificationLevel.RESTRICTED
        
        if self.salary_encrypted:
            return ClassificationLevel.CONFIDENTIAL
        
        return ClassificationLevel.INTERNAL
    
    def to_dict(self, include_sensitive: bool = False, user_role: Optional[str] = None) -> Dict[str, Any]:
        """
        Convert to dictionary with role-based field filtering.
        
        Args:
            include_sensitive: If True, includes encrypted fields (decrypted)
            user_role: User's role for access control
        
        Returns:
            Dictionary with appropriate fields based on role
        """
        base_dict = super().to_dict(include_sensitive)
        
        # Role-based field access
        if user_role == 'auditor':
            base_dict.update({
                'employee_id_tokenized': self.employee_id_tokenized,
                'department': self.department,
                'position': self.position,
            })
            if include_sensitive:
                base_dict.update({
                    'salary': '[DECRYPTED]' if self.salary_encrypted else None,
                    'performance_reviews': '[DECRYPTED]' if self.performance_reviews_encrypted else None,
                })
        elif user_role == 'admin':
            base_dict.update({
                'employee_id_tokenized': self.employee_id_tokenized,
                'department': self.department,
                'position': self.position,
            })
            if include_sensitive:
                base_dict.update({
                    'salary': '[DECRYPTED]' if self.salary_encrypted else None,
                })
        elif user_role in ['teacher', 'student']:
            # Teachers and students can see Internal-Only data
            base_dict.update({
                'employee_id_tokenized': self.employee_id_tokenized,
                'department': self.department,
                'position': self.position,
            })
        else:
            # Minimal data
            base_dict.update({
                'employee_id_tokenized': self.employee_id_tokenized,
            })
        
        return base_dict
    
    def __repr__(self) -> str:
        """String representation (excludes sensitive data)."""
        return f"<StaffRecord(employee_id={self.employee_id_tokenized[:8]}..., classification={self.classification.value})>"

