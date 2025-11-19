"""
Tests for tokenization service.

Tests deterministic tokenization, format-preserving tokenization, and token vault.
"""
import pytest
from flask import Flask
from app import app, db
from services.tokenization import TokenizationService, TokenMapping
import os


@pytest.fixture
def token_service():
    """Create tokenization service for testing."""
    vault_key = os.urandom(32)
    return TokenizationService(vault_key, None)


@pytest.fixture
def token_service_with_db():
    """Create tokenization service with database."""
    app.config['TESTING'] = True
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///:memory:'
    
    with app.app_context():
        db.create_all()
        vault_key = os.urandom(32)
        service = TokenizationService(vault_key, db.session)
        yield service
        db.drop_all()


class TestTokenization:
    """Test tokenization functionality."""
    
    def test_deterministic_tokenization(self, token_service):
        """Test that same input produces same token."""
        uuid1 = "123e4567-e89b-12d3-a456-426614174000"
        uuid2 = "123e4567-e89b-12d3-a456-426614174000"
        
        token1 = token_service.tokenize_uuid(uuid1)
        token2 = token_service.tokenize_uuid(uuid2)
        
        assert token1 == token2, "Deterministic tokenization should produce same token"
    
    def test_different_inputs_produce_different_tokens(self, token_service):
        """Test that different inputs produce different tokens."""
        uuid1 = "123e4567-e89b-12d3-a456-426614174000"
        uuid2 = "987e6543-e21b-34d5-b789-123456789012"
        
        token1 = token_service.tokenize_uuid(uuid1)
        token2 = token_service.tokenize_uuid(uuid2)
        
        assert token1 != token2, "Different inputs should produce different tokens"
    
    def test_format_preserving_email_tokenization(self, token_service):
        """Test format-preserving email tokenization."""
        email = "student123@school.edu"
        tokenized = token_service.tokenize_email(email)
        
        # Should maintain email format
        assert '@' in tokenized
        assert tokenized.endswith('@tokenized.edu') or '@' in tokenized
        assert tokenized != email  # Should be different from original
    
    def test_token_vault_storage(self, token_service_with_db):
        """Test that tokens are stored in vault."""
        uuid = "123e4567-e89b-12d3-a456-426614174000"
        token = token_service_with_db.tokenize_uuid(uuid)
        
        # Check vault
        with app.app_context():
            mapping = TokenMapping.query.filter_by(token=token).first()
            assert mapping is not None
            assert mapping.original_value == uuid
            assert mapping.token_type == 'uuid'
    
    def test_detokenization_authorization(self, token_service_with_db):
        """Test that only auditors can detokenize."""
        uuid = "123e4567-e89b-12d3-a456-426614174000"
        token = token_service_with_db.tokenize_uuid(uuid)
        
        # Try to detokenize as non-auditor (should fail)
        with pytest.raises(PermissionError):
            token_service_with_db.detokenize(token, user_role='admin')
        
        # Try to detokenize as auditor (should succeed)
        original = token_service_with_db.detokenize(token, user_role='auditor')
        assert original == uuid
    
    def test_token_info_without_revealing_value(self, token_service_with_db):
        """Test getting token metadata without revealing original."""
        uuid = "123e4567-e89b-12d3-a456-426614174000"
        token = token_service_with_db.tokenize_uuid(uuid)
        
        info = token_service_with_db.get_token_info(token)
        
        assert info is not None
        assert 'token' in info
        assert 'token_type' in info
        assert 'original_value' not in info  # Should not reveal original


if __name__ == '__main__':
    pytest.main([__file__, '-v'])

