"""
Course model with classification.

This model demonstrates Public and Internal-Only data classification.

Security Notes:
- Course name is Public (no restrictions)
- Enrollment count is Internal-Only (staff only)
- Material cost is Confidential (admin+)
"""
from sqlalchemy import Column, String, Integer, Float, Text, ForeignKey
from sqlalchemy.orm import relationship
from models.base import BaseModel, ClassificationLevel
from typing import Dict, Any, Optional


class Course(BaseModel):
    """
    Course model with classified data fields.
    
    Classification Rules:
    - Public: name, description (no restrictions)
    - Internal-Only: enrollment_count (staff only)
    - Confidential: material_cost (encrypted, admin+)
    """
    __tablename__ = 'courses'
    
    # Public fields
    name = Column(String(200), nullable=False, unique=True, comment='Course name (Public)')
    description = Column(Text, nullable=True, comment='Course description (Public)')
    code = Column(String(20), unique=True, nullable=False, index=True, comment='Course code (Public)')
    
    # Internal-Only fields
    enrollment_count = Column(Integer, default=0, nullable=False, comment='Current enrollment (Internal-Only)')
    
    # Confidential fields (encrypted)
    material_cost_encrypted = Column(Text, nullable=True, comment='Encrypted material cost')
    
    # Relationships - using string to avoid circular imports
    enrollments = relationship('CourseEnrollment', back_populates='course', cascade='all, delete-orphan')
    
    def __init__(self, **kwargs):
        """Initialize course with automatic classification."""
        super().__init__(**kwargs)
        self.classification = self.compute_classification()
    
    def compute_classification(self) -> ClassificationLevel:
        """
        Compute classification based on data presence.
        
        Security: If Confidential data exists, it's Confidential.
        Otherwise, if Internal-Only data exists, it's Internal-Only.
        Default is Public.
        """
        if self.material_cost_encrypted:
            return ClassificationLevel.CONFIDENTIAL
        
        if self.enrollment_count is not None:
            return ClassificationLevel.INTERNAL
        
        return ClassificationLevel.PUBLIC
    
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
        
        # Public fields - everyone can see
        base_dict.update({
            'name': self.name,
            'description': self.description,
            'code': self.code,
        })
        
        # Role-based field access
        if user_role in ['teacher', 'admin', 'auditor']:
            # Internal-Only fields
            base_dict.update({
                'enrollment_count': self.enrollment_count,
            })
        
        if user_role in ['admin', 'auditor'] and include_sensitive:
            # Confidential fields
            base_dict.update({
                'material_cost': '[DECRYPTED]' if self.material_cost_encrypted else None,
            })
        
        return base_dict
    
    def __repr__(self) -> str:
        """String representation."""
        return f"<Course(code={self.code}, name={self.name}, classification={self.classification.value})>"


class CourseEnrollment(BaseModel):
    """
    Course enrollment relationship model.
    
    Links students to courses with enrollment metadata.
    Classification: Internal-Only (staff can see enrollments)
    """
    __tablename__ = 'course_enrollments'
    
    student_id = Column(Integer, ForeignKey('student_profiles.id'), nullable=False, index=True, comment='Reference to student')
    course_id = Column(Integer, ForeignKey('courses.id'), nullable=False, index=True, comment='Reference to course')
    
    # Relationships - using strings to avoid circular imports
    student = relationship('StudentProfile', back_populates='enrollments')
    course = relationship('Course', back_populates='enrollments')
    
    def __init__(self, **kwargs):
        """Initialize enrollment with Internal-Only classification."""
        super().__init__(**kwargs)
        self.classification = ClassificationLevel.INTERNAL
    
    def to_dict(self, include_sensitive: bool = False, user_role: Optional[str] = None) -> Dict[str, Any]:
        """Convert to dictionary."""
        base_dict = super().to_dict(include_sensitive)
        base_dict.update({
            'student_id': self.student_id,
            'course_id': self.course_id,
        })
        return base_dict

