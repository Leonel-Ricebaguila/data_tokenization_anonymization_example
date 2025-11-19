# GDPR-Compliant Data Protection Demonstration Platform

A comprehensive, educational web platform that simulates a school management system while demonstrating advanced data protection techniques, GDPR compliance, and security best practices.

## 🎯 Project Overview

This platform serves as both a functional tool and an interactive learning resource for understanding:
- GDPR compliance requirements
- Data tokenization and anonymization
- 4-tier data classification system
- Role-based access control (RBAC)
- Defense-in-depth security architecture
- Complete audit trail implementation

## ✨ Key Features

### Security Architecture
- **4-Tier Data Classification**: Public, Internal-Only, Confidential, Restricted
- **AES-256-GCM Encryption**: At rest for sensitive data
- **TLS 1.3 Encryption**: In transit
- **Role-Based Access Control**: 4 roles (student, teacher, admin, auditor)
- **Complete Audit Trail**: GDPR Article 30 compliance
- **Rate Limiting**: Protection against brute force attacks
- **Security Headers**: CSP, HSTS, X-Frame-Options

### Data Protection
- **Tokenization**: Deterministic tokens for unique IDs
- **Format-Preserving Tokenization**: For emails and structured data
- **PII Detection**: Automatic detection using Presidio
- **k-Anonymity**: k=5 for data exports
- **Re-identification Risk Scoring**: Assess data privacy risks

### GDPR Compliance
- **Article 15 - Right to Access**: User data export in JSON format
- **Article 17 - Right to Erasure**: Secure data anonymization
- **Article 30 - Record Keeping**: Complete audit trail
- **Data Minimization**: Automatic purging of logs after 30 days
- **Consent Management**: Granular consent tracking

### Educational Features
- **Interactive Security Dashboard**: Real-time classification statistics
- **GDPR Compliance Score**: Visual compliance metrics
- **Audit Log Viewer**: For auditor role
- **Security Documentation**: Inline code comments explaining security decisions

## 🏗️ Project Structure

```
school_platform/
├── app.py                 # Main Flask application
├── config.py              # Environment-based configuration
├── models/
│   ├── base.py            # Base model with classification mixin
│   ├── user.py            # User model with RBAC
│   ├── student.py         # Student profile model
│   ├── staff.py           # Staff record model
│   ├── course.py          # Course model
│   └── audit.py           # Audit log model
├── services/
│   ├── tokenization.py    # Token vault service
│   ├── anonymization.py   # PII scrubbing service
│   └── classification.py  # Data classification engine
├── utils/
│   ├── encryption.py      # Crypto helpers (AES-256-GCM)
│   └── validators.py      # Input validation
├── templates/             # HTML templates
├── tests/                 # Test suite
│   ├── test_security.py
│   ├── test_tokenization.py
│   └── test_gdpr.py
├── migrations/            # Database migrations
├── docs/                  # Documentation
├── requirements.txt       # Python dependencies
├── SECURITY.md            # Security documentation
└── GDPR_COMPLIANCE.md     # GDPR compliance mapping
```

## 🚀 Quick Start

### Prerequisites
- Python 3.10+
- pip
- (Optional) PostgreSQL for production

### Installation

1. **Clone the repository**
```bash
git clone <repository-url>
cd data_tokenization_anonymization_example
```

2. **Create virtual environment**
```bash
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
```

3. **Install dependencies**
```bash
pip install -r requirements.txt
```

4. **Set up environment variables**
```bash
cp .env.example .env
# Edit .env with your configuration
```

5. **Initialize database**
```bash
flask db init
flask db migrate -m "Initial migration"
flask db upgrade
```

6. **Run the application**
```bash
python app.py
```

7. **Access the platform**
- Open browser to `http://localhost:5000`
- Login with default admin credentials:
  - Username: `admin`
  - Password: `admin123` (⚠️ Change in production!)

## 🔐 Default Credentials

**⚠️ WARNING**: These are for development only. Change all passwords in production!

- **Admin**: `admin` / `admin123`
- Create additional users through the application

## 📊 Data Classification System

### Public (Green)
- **Description**: No restrictions, can be published
- **Examples**: Course catalogs, published schedules
- **Access**: All roles
- **Encryption**: Not required

### Internal-Only (Yellow)
- **Description**: Staff access only
- **Examples**: Staff directories, departmental budgets
- **Access**: Teacher, Admin, Auditor
- **Encryption**: Not required

### Confidential (Orange)
- **Description**: Restricted access, encrypted
- **Examples**: Student grades, personal contact details
- **Access**: Admin, Auditor
- **Encryption**: Required (AES-256-GCM)

### Restricted (Red)
- **Description**: Highest security, strict controls
- **Examples**: Medical records, financial aid data
- **Access**: Auditor only
- **Encryption**: Required (AES-256-GCM)

## 🧪 Testing

Run the test suite:

```bash
pytest tests/ -v
```

Test coverage includes:
- Security tests (encryption, access control, rate limiting)
- Tokenization tests (deterministic tokens, format-preserving)
- GDPR compliance tests (Right to Access, Right to Erasure, audit logging)

## 📚 Documentation

- **SECURITY.md**: Comprehensive security documentation, threat model, and security controls
- **GDPR_COMPLIANCE.md**: Detailed mapping of platform features to GDPR articles

## 🔒 Security Features

### Authentication & Authorization
- Bcrypt password hashing (cost factor 12)
- Session management with 15-minute timeout
- Role-based access control (RBAC)
- Classification-based access control

### Data Protection
- AES-256-GCM encryption at rest
- TLS 1.3 encryption in transit
- Deterministic tokenization
- Format-preserving tokenization
- k-anonymity (k=5) for data exports

### Security Headers
- Content Security Policy (CSP)
- HTTP Strict Transport Security (HSTS)
- X-Frame-Options
- Secure cookies (HTTP-only, SameSite)

### Input Validation
- WTForms for form validation
- HTML entity escaping
- SQL injection prevention (parameterized queries)
- File upload security (type restriction, size limits)

## 📋 GDPR Features

### Right to Access (Article 15)
- Users can request their personal data
- Data exported in machine-readable JSON format
- Includes classification labels
- Action logged in audit trail

### Right to Erasure (Article 17)
- Users can request data deletion
- Data is anonymized (cascade anonymization)
- Account deactivation
- Action logged with GDPR article reference

### Record Keeping (Article 30)
- Complete audit trail of all data access
- All modifications logged
- Classification level tracked
- Automatic purging after retention period

## 🛠️ Configuration

### Environment Variables

Create a `.env` file with:

```env
# Flask Configuration
SECRET_KEY=your-secret-key-here
FLASK_ENV=development

# Database
DATABASE_URL=sqlite:///school_platform.db

# Encryption Keys (generate secure random keys)
ENCRYPTION_KEY=your-32-byte-encryption-key
TOKEN_VAULT_KEY=your-32-byte-vault-key

# API Keys
CLASSIFICATION_API_KEY=your-api-key

# Optional: Redis for rate limiting
REDIS_URL=redis://localhost:6379/0
```

**⚠️ Security Note**: In production:
- Use strong, randomly generated keys
- Store keys in a secure key management service (AWS KMS, HashiCorp Vault)
- Rotate keys every 90 days
- Use environment variables or secrets management

## 🎓 Educational Value

This platform is designed for educational purposes to demonstrate:
1. **Security Best Practices**: Defense-in-depth, encryption, access controls
2. **GDPR Compliance**: Implementation of data subject rights
3. **Data Protection Techniques**: Tokenization, anonymization, classification
4. **Audit and Compliance**: Complete audit trail for accountability

## ⚠️ Production Considerations

Before deploying to production:

1. **Change default passwords**
2. **Use production database** (PostgreSQL)
3. **Set strong encryption keys** (use key management service)
4. **Enable HTTPS** (TLS 1.3)
5. **Configure Redis** for rate limiting
6. **Set up monitoring** and alerting
7. **Regular security audits**
8. **Backup strategy**
9. **Disaster recovery plan**
10. **GDPR compliance review**

## 📝 License

This project is for educational purposes. Use at your own risk in production environments.

## 🤝 Contributing

This is an educational demonstration platform. Contributions and improvements are welcome!

## 📞 Support

For questions or issues:
1. Review the documentation (SECURITY.md, GDPR_COMPLIANCE.md)
2. Check the inline code comments
3. Review the test suite for usage examples

## 🎯 Success Criteria

✅ All Restricted data encrypted at rest  
✅ No PII in logs or error messages  
✅ Tokenization reversible only by auditors  
✅ k-anonymity achieved for datasets > 5 records  
✅ Zero critical security linting issues  
✅ Complete GDPR compliance documentation  

---

**Built with security and education in mind** 🔒📚

