"""
Data classification service for automatic classification assignment.

This service implements the 4-tier classification system and provides
APIs for classification management and enforcement.

Security Notes:
- Classification determines access controls and encryption requirements
- Classification changes are audited
- API key required for classification service access
"""
from typing import Dict, Any, Optional, List
from models.base import ClassificationLevel
from datetime import datetime


class ClassificationService:
    """
    Service for managing data classification.
    
    Implements:
    - Automatic classification based on data content
    - Classification change tracking
    - Access control enforcement
    - Classification statistics
    """
    
    # Classification rules mapping data types to classification levels
    CLASSIFICATION_RULES = {
        'public': {
            'description': 'Public data - no restrictions',
            'color': 'green',
            'examples': ['course catalogs', 'published schedules'],
            'encryption_required': False,
            'access_roles': ['student', 'teacher', 'admin', 'auditor']
        },
        'internal': {
            'description': 'Internal-Only - staff access',
            'color': 'yellow',
            'examples': ['staff directories', 'departmental budgets'],
            'encryption_required': False,
            'access_roles': ['teacher', 'admin', 'auditor']
        },
        'confidential': {
            'description': 'Confidential - restricted access, encrypted',
            'color': 'orange',
            'examples': ['student grades', 'personal contact details'],
            'encryption_required': True,
            'access_roles': ['admin', 'auditor']
        },
        'restricted': {
            'description': 'Restricted - highest security, strict controls',
            'color': 'red',
            'examples': ['student medical records', 'financial aid data'],
            'encryption_required': True,
            'access_roles': ['auditor']  # Only auditors by default
        }
    }
    
    def __init__(self):
        """Initialize classification service."""
        pass
    
    def classify_data(self, data_fields: Dict[str, Any], data_type: str = 'generic') -> ClassificationLevel:
        """
        Automatically classify data based on field content.
        
        Args:
            data_fields: Dictionary of field names and values
            data_type: Type of data (e.g., 'student', 'staff', 'course')
        
        Returns:
            Appropriate ClassificationLevel
        
        Security: Classification is based on presence of sensitive fields.
        """
        # Field-based classification rules
        restricted_fields = ['medical', 'health', 'financial_aid', 'ssn', 'performance_review']
        confidential_fields = ['email', 'phone', 'address', 'salary', 'grade', 'dob', 'date_of_birth']
        internal_fields = ['enrollment', 'department', 'budget']
        
        # Check for restricted fields
        field_names_lower = [f.lower() for f in data_fields.keys()]
        for field in field_names_lower:
            if any(rf in field for rf in restricted_fields):
                return ClassificationLevel.RESTRICTED
        
        # Check for confidential fields
        for field in field_names_lower:
            if any(cf in field for cf in confidential_fields):
                return ClassificationLevel.CONFIDENTIAL
        
        # Check for internal fields
        for field in field_names_lower:
            if any(inf in field for inf in internal_fields):
                return ClassificationLevel.INTERNAL
        
        # Default to public
        return ClassificationLevel.PUBLIC
    
    def get_classification_info(self, level: ClassificationLevel) -> Dict[str, Any]:
        """
        Get information about a classification level.
        
        Args:
            level: ClassificationLevel enum value
        
        Returns:
            Dictionary with classification information
        """
        level_str = level.value if isinstance(level, ClassificationLevel) else str(level)
        return self.CLASSIFICATION_RULES.get(level_str, {})
    
    def can_access(self, user_role: str, classification: ClassificationLevel) -> bool:
        """
        Check if a user role can access data with given classification.
        
        Args:
            user_role: User's role
            classification: Data classification level
        
        Returns:
            True if access is allowed, False otherwise
        
        Security: Enforces role-based access control based on classification.
        """
        level_str = classification.value if isinstance(classification, ClassificationLevel) else str(classification)
        info = self.CLASSIFICATION_RULES.get(level_str, {})
        allowed_roles = info.get('access_roles', [])
        
        return user_role in allowed_roles
    
    def requires_encryption(self, classification: ClassificationLevel) -> bool:
        """
        Check if classification level requires encryption.
        
        Args:
            classification: Classification level
        
        Returns:
            True if encryption is required
        """
        level_str = classification.value if isinstance(classification, ClassificationLevel) else str(classification)
        info = self.CLASSIFICATION_RULES.get(level_str, {})
        return info.get('encryption_required', False)
    
    def get_classification_statistics(self, records: List[Any]) -> Dict[str, Any]:
        """
        Get statistics about classification distribution.
        
        Args:
            records: List of records with classification attribute
        
        Returns:
            Dictionary with classification statistics
        """
        stats = {
            'total': len(records),
            'by_level': {},
            'encryption_required': 0,
            'public_count': 0,
            'internal_count': 0,
            'confidential_count': 0,
            'restricted_count': 0
        }
        
        for record in records:
            if hasattr(record, 'classification'):
                level = record.classification
                level_str = level.value if isinstance(level, ClassificationLevel) else str(level)
                
                stats['by_level'][level_str] = stats['by_level'].get(level_str, 0) + 1
                
                if self.requires_encryption(level):
                    stats['encryption_required'] += 1
                
                if level_str == 'public':
                    stats['public_count'] += 1
                elif level_str == 'internal':
                    stats['internal_count'] += 1
                elif level_str == 'confidential':
                    stats['confidential_count'] += 1
                elif level_str == 'restricted':
                    stats['restricted_count'] += 1
        
        return stats
    
    def validate_classification_change(
        self,
        old_classification: ClassificationLevel,
        new_classification: ClassificationLevel,
        user_role: str
    ) -> tuple[bool, Optional[str]]:
        """
        Validate if a classification change is allowed.
        
        Args:
            old_classification: Current classification
            new_classification: Proposed new classification
            user_role: Role of user making change
        
        Returns:
            Tuple of (is_allowed, error_message)
        
        Security: Only admins can change classifications, and downgrades require justification.
        """
        # Only admins can change classifications
        if user_role not in ['admin', 'auditor']:
            return False, "Only admins and auditors can change classifications"
        
        # Downgrading (going to lower security) requires special justification
        security_levels = {
            ClassificationLevel.RESTRICTED: 4,
            ClassificationLevel.CONFIDENTIAL: 3,
            ClassificationLevel.INTERNAL: 2,
            ClassificationLevel.PUBLIC: 1
        }
        
        old_level = security_levels.get(old_classification, 0)
        new_level = security_levels.get(new_classification, 0)
        
        if new_level < old_level:
            # Downgrading - requires auditor approval
            if user_role != 'auditor':
                return False, "Classification downgrade requires auditor approval"
        
        return True, None


# Global service instance
_classification_service: Optional[ClassificationService] = None


def get_classification_service() -> ClassificationService:
    """Get or create classification service."""
    global _classification_service
    if _classification_service is None:
        _classification_service = ClassificationService()
    return _classification_service

