"""
Audit log model for GDPR Article 30 compliance.

This model tracks all data access and modifications to ensure
complete audit trail for compliance and security monitoring.

Security Notes:
- All audit logs are Restricted (auditor-only access)
- Logs are automatically purged after retention period (data minimization)
- No PII is stored in logs (privacy by design)
"""
from sqlalchemy import Column, String, Text, Integer, JSON, Enum
from sqlalchemy.types import TypeDecorator, VARCHAR
import json
from datetime import datetime
from models.base import BaseModel, ClassificationLevel
from typing import Dict, Any, Optional
import enum


class AuditAction(enum.Enum):
    """Types of actions that can be audited."""
    CREATE = 'create'
    READ = 'read'
    UPDATE = 'update'
    DELETE = 'delete'
    EXPORT = 'export'  # GDPR Right to Access
    ERASURE = 'erasure'  # GDPR Right to Erasure
    ACCESS_DENIED = 'access_denied'
    CLASSIFICATION_CHANGE = 'classification_change'


class AuditLog(BaseModel):
    """
    Audit log entry for tracking all data access and modifications.
    
    GDPR Article 30 Compliance:
    - Records who accessed what data and when
    - Tracks data modifications and deletions
    - Enables data subject access requests
    - Supports data breach investigation
    
    Security: All audit logs are Restricted classification.
    """
    __tablename__ = 'audit_logs'
    
    # Action details
    action = Column(Enum(AuditAction), nullable=False, index=True, comment='Type of action performed')
    resource_type = Column(String(100), nullable=False, index=True, comment='Type of resource (e.g., StudentProfile)')
    resource_id = Column(Integer, nullable=False, index=True, comment='ID of the resource')
    
    # User information (no PII - only user ID)
    user_id = Column(Integer, nullable=True, index=True, comment='ID of user who performed action')
    user_role = Column(String(50), nullable=True, comment='Role of user at time of action')
    ip_address = Column(String(45), nullable=True, comment='IP address (anonymized if needed)')
    
    # Action metadata
    details = Column(Text, nullable=True, comment='JSON details of the action')
    classification_at_time = Column(Enum(ClassificationLevel), nullable=True, comment='Classification at time of action')
    
    # GDPR-specific fields
    gdpr_article = Column(String(50), nullable=True, comment='Relevant GDPR article (e.g., Article 15, 17)')
    consent_tracked = Column(String(10), nullable=True, comment='Whether consent was tracked for this action')
    
    def __init__(self, **kwargs):
        """Initialize audit log with Restricted classification."""
        super().__init__(**kwargs)
        # Security: Audit logs are always Restricted
        self.classification = ClassificationLevel.RESTRICTED
    
    @staticmethod
    def log_action(
        action: AuditAction,
        resource_type: str,
        resource_id: int,
        user_id: Optional[int] = None,
        user_role: Optional[str] = None,
        ip_address: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
        classification: Optional[ClassificationLevel] = None,
        gdpr_article: Optional[str] = None,
        db_session=None
    ):
        """
        Create an audit log entry.
        
        Args:
            action: Type of action performed
            resource_type: Type of resource (e.g., 'StudentProfile')
            resource_id: ID of the resource
            user_id: ID of user performing action
            user_role: Role of user
            ip_address: IP address (will be anonymized if needed)
            details: Additional details as dictionary
            classification: Classification level of resource
            gdpr_article: Relevant GDPR article
            db_session: Database session to commit log
        
        Security: This method should be called for all data access/modification.
        """
        # Security: Sanitize IP address (remove last octet for privacy)
        if ip_address:
            ip_parts = ip_address.split('.')
            if len(ip_parts) == 4:
                ip_address = '.'.join(ip_parts[:3]) + '.xxx'
        
        # Security: Never log PII in details
        if details:
            # Remove potential PII from details
            pii_keys = ['email', 'name', 'phone', 'ssn', 'address']
            details = {k: v for k, v in details.items() if k.lower() not in pii_keys}
        
        log_entry = AuditLog(
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            user_id=user_id,
            user_role=user_role,
            ip_address=ip_address,
            details=json.dumps(details) if details else None,
            classification_at_time=classification,
            gdpr_article=gdpr_article
        )
        
        if db_session:
            db_session.add(log_entry)
            db_session.commit()
        
        return log_entry
    
    def to_dict(self, include_sensitive: bool = False, user_role: Optional[str] = None) -> Dict[str, Any]:
        """
        Convert to dictionary.
        
        Security: Only auditors can view audit logs.
        """
        if user_role != 'auditor':
            return {'error': 'Access denied: Audit logs are Restricted'}
        
        base_dict = super().to_dict(include_sensitive)
        base_dict.update({
            'action': self.action.value if self.action else None,
            'resource_type': self.resource_type,
            'resource_id': self.resource_id,
            'user_id': self.user_id,
            'user_role': self.user_role,
            'ip_address': self.ip_address,
            'classification_at_time': self.classification_at_time.value if self.classification_at_time else None,
            'gdpr_article': self.gdpr_article,
            'consent_tracked': self.consent_tracked,
        })
        
        if self.details:
            try:
                base_dict['details'] = json.loads(self.details)
            except json.JSONDecodeError:
                base_dict['details'] = self.details
        
        return base_dict
    
    def __repr__(self) -> str:
        """String representation."""
        return f"<AuditLog(action={self.action.value if self.action else None}, resource={self.resource_type}:{self.resource_id})>"

