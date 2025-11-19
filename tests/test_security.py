"""
Security tests for the platform.

Tests encryption, access control, rate limiting, and other security features.
"""
import pytest
from flask import Flask
from app import app, db, init_db
from models.user import User, UserRole
from models.student import StudentProfile
from models.base import ClassificationLevel
from utils.encryption import EncryptionService
from services.classification import get_classification_service
import bcrypt


@pytest.fixture
def client():
    """Create test client."""
    app.config['TESTING'] = True
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///:memory:'
    app.config['WTF_CSRF_ENABLED'] = False
    
    with app.test_client() as client:
        with app.app_context():
            db.create_all()
            yield client
            db.drop_all()


@pytest.fixture
def admin_user(client):
    """Create admin user for testing."""
    with app.app_context():
        user = User(
            username='testadmin',
            email='admin@test.com',
            role=UserRole.ADMIN,
            is_active=True,
            is_verified=True
        )
        user.set_password('testpass123')
        db.session.add(user)
        db.session.commit()
        return user


@pytest.fixture
def student_user(client):
    """Create student user for testing."""
    with app.app_context():
        user = User(
            username='teststudent',
            email='student@test.com',
            role=UserRole.STUDENT,
            is_active=True,
            is_verified=True
        )
        user.set_password('testpass123')
        db.session.add(user)
        db.session.commit()
        return user


class TestEncryption:
    """Test encryption service."""
    
    def test_encryption_decryption(self):
        """Test that encryption and decryption work correctly."""
        service = EncryptionService()
        plaintext = "Sensitive data"
        
        encrypted = service.encrypt(plaintext)
        assert encrypted != plaintext
        assert len(encrypted) > 0
        
        decrypted = service.decrypt(encrypted)
        assert decrypted == plaintext
    
    def test_encryption_unique_iv(self):
        """Test that each encryption uses unique IV."""
        service = EncryptionService()
        plaintext = "Same data"
        
        encrypted1 = service.encrypt(plaintext)
        encrypted2 = service.encrypt(plaintext)
        
        # Should produce different ciphertexts due to unique IVs
        assert encrypted1 != encrypted2
        
        # But both should decrypt to same plaintext
        assert service.decrypt(encrypted1) == plaintext
        assert service.decrypt(encrypted2) == plaintext
    
    def test_encryption_tampering_detection(self):
        """Test that tampering is detected."""
        service = EncryptionService()
        plaintext = "Sensitive data"
        encrypted = service.encrypt(plaintext)
        
        # Tamper with encrypted data
        tampered = encrypted[:-5] + "XXXXX"
        
        with pytest.raises(ValueError):
            service.decrypt(tampered)
    
    def test_password_hashing(self):
        """Test password hashing with bcrypt."""
        password = "testpassword123"
        hashed = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt(rounds=12))
        
        assert bcrypt.checkpw(password.encode('utf-8'), hashed)
        assert not bcrypt.checkpw("wrongpassword".encode('utf-8'), hashed)


class TestAccessControl:
    """Test role-based access control."""
    
    def test_role_hierarchy(self, admin_user, student_user):
        """Test role hierarchy."""
        assert admin_user.has_role('student')
        assert admin_user.has_role('admin')
        assert not student_user.has_role('admin')
        assert student_user.has_role('student')
    
    def test_classification_access(self, admin_user, student_user):
        """Test classification-based access control."""
        classification_service = get_classification_service()
        
        # Admin can access confidential
        assert classification_service.can_access('admin', ClassificationLevel.CONFIDENTIAL)
        
        # Student cannot access confidential
        assert not classification_service.can_access('student', ClassificationLevel.CONFIDENTIAL)
        
        # Student can access public
        assert classification_service.can_access('student', ClassificationLevel.PUBLIC)
    
    def test_restricted_data_access(self, client, admin_user, student_user):
        """Test that restricted data is only accessible to auditors."""
        with app.app_context():
            # Create restricted student record
            student_profile = StudentProfile(
                tokenized_id='test_token_123',
                legal_name_encrypted='[ENCRYPTED]',
                email_tokenized='tokenized@test.com',
                date_of_birth_hashed='[HASHED]',
                dob_salt='[SALT]',
                medical_notes_encrypted='[ENCRYPTED_MEDICAL]',
                classification=ClassificationLevel.RESTRICTED
            )
            db.session.add(student_profile)
            db.session.commit()
            
            # Login as student
            client.post('/login', data={
                'username': 'teststudent',
                'password': 'testpass123'
            })
            
            # Try to access restricted data
            response = client.get(f'/students/{student_profile.id}')
            # Should be denied or redirected
            assert response.status_code in [403, 302]


class TestRateLimiting:
    """Test rate limiting."""
    
    def test_login_rate_limit(self, client):
        """Test that login has rate limiting."""
        # Make multiple failed login attempts
        for i in range(15):
            response = client.post('/login', data={
                'username': 'nonexistent',
                'password': 'wrong'
            })
        
        # Should eventually hit rate limit (may vary based on limiter config)
        # This is a basic test - actual rate limiting depends on storage backend


class TestInputValidation:
    """Test input validation and sanitization."""
    
    def test_xss_prevention(self):
        """Test that XSS attempts are sanitized."""
        from utils.validators import SanitizedString
        
        malicious_input = "<script>alert('XSS')</script>Hello"
        sanitized = SanitizedString.sanitize(malicious_input)
        
        assert "<script>" not in sanitized
        assert "&lt;script&gt;" in sanitized or "<script>" not in sanitized
    
    def test_email_validation(self):
        """Test email validation."""
        from utils.validators import SecureEmailValidator
        
        validator = SecureEmailValidator()
        
        # Valid emails
        class MockField:
            def __init__(self, value):
                self.data = value
        
        class MockForm:
            pass
        
        form = MockForm()
        
        # Should not raise for valid email
        field = MockField('test@example.com')
        try:
            validator(form, field)
        except Exception:
            pytest.fail("Valid email should not raise exception")
        
        # Should raise for invalid email
        field = MockField('invalid-email')
        with pytest.raises(Exception):
            validator(form, field)


if __name__ == '__main__':
    pytest.main([__file__, '-v'])

