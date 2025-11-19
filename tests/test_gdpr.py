"""
GDPR compliance tests.

Tests Right to Access, Right to Erasure, consent management, and audit logging.
"""
import pytest
import json
from flask import Flask
from app import app, db
from models.user import User, UserRole
from models.student import StudentProfile
from models.audit import AuditLog, AuditAction
from models.base import ClassificationLevel
from datetime import datetime, timedelta


@pytest.fixture
def client():
    """Create test client."""
    app.config['TESTING'] = True
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///:memory:'
    app.config['WTF_CSRF_ENABLED'] = False
    
    with app.test_client() as client:
        with app.app_context():
            db.create_all()
            
            # Create test user
            user = User(
                username='testuser',
                email='test@example.com',
                role=UserRole.STUDENT,
                is_active=True,
                is_verified=True,
                consent_given=True
            )
            user.set_password('testpass123')
            db.session.add(user)
            db.session.commit()
            
            yield client
            db.drop_all()


def login(client, username='testuser', password='testpass123'):
    """Helper to login."""
    return client.post('/login', data={
        'username': username,
        'password': password
    }, follow_redirects=True)


class TestRightToAccess:
    """Test GDPR Article 15: Right to Access."""
    
    def test_access_request_requires_login(self, client):
        """Test that access request requires authentication."""
        response = client.get('/gdpr/access-request')
        assert response.status_code == 302  # Redirect to login
    
    def test_access_request_returns_json(self, client):
        """Test that access request returns user data in JSON format."""
        login(client)
        
        response = client.post('/gdpr/access-request', follow_redirects=False)
        
        # Should return JSON file download
        assert response.status_code == 200
        assert 'application/json' in response.content_type or 'attachment' in response.headers.get('Content-Disposition', '')
    
    def test_access_request_logs_audit(self, client):
        """Test that access request creates audit log."""
        login(client)
        
        initial_count = AuditLog.query.count()
        client.post('/gdpr/access-request')
        
        # Should create audit log
        new_count = AuditLog.query.count()
        assert new_count > initial_count
        
        # Check audit log details
        log = AuditLog.query.filter_by(action=AuditAction.EXPORT).first()
        assert log is not None
        assert log.gdpr_article == 'Article 15'


class TestRightToErasure:
    """Test GDPR Article 17: Right to Erasure."""
    
    def test_erasure_request_requires_confirmation(self, client):
        """Test that erasure requires explicit confirmation."""
        login(client)
        
        # Try without confirmation
        response = client.post('/gdpr/erasure-request', data={
            'confirm': 'wrong'
        })
        
        # Should show error
        assert b'DELETE' in response.data or response.status_code != 302
    
    def test_erasure_anonymizes_data(self, client):
        """Test that erasure anonymizes user data."""
        login(client)
        
        with app.app_context():
            user = User.query.filter_by(username='testuser').first()
            
            # Create student profile
            student = StudentProfile(
                tokenized_id=f'user_{user.id}',
                legal_name_encrypted='John Doe',
                email_tokenized='test@example.com',
                date_of_birth_hashed='[HASHED]',
                dob_salt='[SALT]'
            )
            db.session.add(student)
            db.session.commit()
            
            # Request erasure
            response = client.post('/gdpr/erasure-request', data={
                'confirm': 'DELETE'
            }, follow_redirects=True)
            
            # Check that data is anonymized
            db.session.refresh(student)
            assert '[ANONYMIZED]' in student.legal_name_encrypted or student.legal_name_encrypted == '[ANONYMIZED]'
    
    def test_erasure_logs_audit(self, client):
        """Test that erasure creates audit log."""
        login(client)
        
        initial_count = AuditLog.query.filter_by(action=AuditAction.ERASURE).count()
        
        client.post('/gdpr/erasure-request', data={
            'confirm': 'DELETE'
        })
        
        # Should create audit log
        new_count = AuditLog.query.filter_by(action=AuditAction.ERASURE).count()
        assert new_count > initial_count
        
        log = AuditLog.query.filter_by(action=AuditAction.ERASURE).first()
        assert log.gdpr_article == 'Article 17'


class TestAuditLogging:
    """Test audit logging for GDPR Article 30 compliance."""
    
    def test_all_actions_are_logged(self, client):
        """Test that data access actions are logged."""
        login(client)
        
        initial_count = AuditLog.query.count()
        
        # Perform various actions
        client.get('/dashboard')
        client.get('/students')
        
        # Should have created audit logs
        new_count = AuditLog.query.count()
        assert new_count > initial_count
    
    def test_audit_logs_contain_required_fields(self, client):
        """Test that audit logs contain GDPR-required information."""
        login(client)
        
        client.get('/dashboard')
        
        log = AuditLog.query.order_by(AuditLog.created_at.desc()).first()
        assert log is not None
        assert log.action is not None
        assert log.resource_type is not None
        assert log.resource_id is not None
        assert log.user_id is not None
        assert log.created_at is not None


class TestDataMinimization:
    """Test GDPR data minimization principle."""
    
    def test_old_logs_can_be_purged(self, client):
        """Test that old audit logs can be purged."""
        with app.app_context():
            # Create admin user
            admin = User(
                username='admin',
                email='admin@test.com',
                role=UserRole.ADMIN,
                is_active=True
            )
            admin.set_password('admin123')
            db.session.add(admin)
            db.session.commit()
            
            # Create old audit log
            old_log = AuditLog(
                action=AuditAction.READ,
                resource_type='test',
                resource_id=1,
                created_at=datetime.utcnow() - timedelta(days=31)
            )
            db.session.add(old_log)
            db.session.commit()
            
            # Login as admin
            client.post('/login', data={
                'username': 'admin',
                'password': 'admin123'
            })
            
            # Purge old logs
            initial_count = AuditLog.query.count()
            client.post('/admin/purge-logs')
            
            # Should have deleted old log
            new_count = AuditLog.query.count()
            assert new_count < initial_count


if __name__ == '__main__':
    pytest.main([__file__, '-v'])

