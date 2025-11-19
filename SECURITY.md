# Security Documentation

## Threat Model

This document outlines the security architecture, threat model, and security controls implemented in the GDPR-Compliant Data Protection Platform.

### Security Objectives

1. **Confidentiality**: Protect sensitive data from unauthorized access
2. **Integrity**: Ensure data has not been tampered with
3. **Availability**: Maintain system availability while protecting against attacks
4. **Accountability**: Track all data access and modifications for audit

### Threat Categories

#### 1. Unauthorized Access
- **Threat**: Attackers attempting to access restricted data
- **Mitigation**: 
  - Role-based access control (RBAC)
  - Classification-based access controls
  - Strong authentication with bcrypt password hashing
  - Session management with 15-minute timeout

#### 2. Data Breaches
- **Threat**: Unauthorized disclosure of sensitive data
- **Mitigation**:
  - AES-256-GCM encryption at rest for Confidential and Restricted data
  - TLS 1.3 encryption in transit
  - Tokenization for unique identifiers
  - Format-preserving tokenization for structured data

#### 3. Injection Attacks
- **Threat**: SQL injection, XSS, command injection
- **Mitigation**:
  - Parameterized queries (SQLAlchemy ORM)
  - Input validation and sanitization
  - WTForms for form validation
  - HTML entity escaping in templates

#### 4. Brute Force Attacks
- **Threat**: Password guessing and account enumeration
- **Mitigation**:
  - Rate limiting (10 req/min for auth, 60 req/min general)
  - Account lockout after failed attempts
  - Strong password requirements (bcrypt cost factor 12)

#### 5. Session Hijacking
- **Threat**: Unauthorized use of user sessions
- **Mitigation**:
  - Secure, HTTP-only cookies
  - SameSite cookie attribute
  - Server-side session storage
  - Session timeout (15 minutes)

#### 6. Re-identification Attacks
- **Threat**: Re-identifying individuals from anonymized data
- **Mitigation**:
  - k-anonymity (k=5) for data exports
  - Re-identification risk scoring
  - Quasi-identifier generalization

### Security Architecture

#### Defense-in-Depth Layers

1. **Network Layer**
   - TLS 1.3 encryption
   - Security headers (HSTS, CSP, X-Frame-Options)
   - Rate limiting

2. **Application Layer**
   - Authentication and authorization
   - Input validation
   - Output encoding
   - Error handling (no information leakage)

3. **Data Layer**
   - Encryption at rest (AES-256-GCM)
   - Tokenization
   - Classification-based access controls
   - Audit logging

4. **Process Layer**
   - Secure coding practices
   - Regular security audits
   - Automated vulnerability scanning

### Security Controls

#### Authentication
- **Password Hashing**: bcrypt with cost factor 12
- **Session Management**: Server-side, 15-minute timeout
- **Multi-factor Authentication**: Not implemented (can be added)

#### Authorization
- **Role-Based Access Control (RBAC)**: 4 roles (student, teacher, admin, auditor)
- **Classification-Based Access**: Data classification determines access
- **Principle of Least Privilege**: Users only access data they need

#### Encryption
- **Algorithm**: AES-256-GCM (authenticated encryption)
- **Key Management**: Environment variables (production: use key management service)
- **Key Rotation**: Every 90 days (simulated)

#### Data Protection
- **Tokenization**: Deterministic tokens for unique IDs
- **Format-Preserving Tokenization**: For emails and structured data
- **Anonymization**: Presidio-based PII detection and removal
- **k-Anonymity**: Minimum group size of 5 for data exports

#### Audit and Logging
- **Complete Audit Trail**: All data access and modifications logged
- **No PII in Logs**: Logs never contain sensitive data
- **Retention**: 30 days (GDPR data minimization)
- **Access Control**: Only auditors can view audit logs

#### Input Validation
- **Whitelist Validation**: Only allow known good input
- **Sanitization**: HTML entity escaping, SQL injection prevention
- **File Upload Security**: Type restriction, size limits, content scanning

#### Security Headers
- **Content Security Policy (CSP)**: Restricts resource loading
- **HTTP Strict Transport Security (HSTS)**: Forces HTTPS
- **X-Frame-Options**: Prevents clickjacking
- **X-Content-Type-Options**: Prevents MIME sniffing

### Vulnerability Management

#### Automated Scanning
- **Bandit**: Python security linter
- **Safety**: Dependency vulnerability scanner
- **Regular Updates**: Keep dependencies up to date

#### Security Testing
- **Unit Tests**: Test security functions
- **Integration Tests**: Test access controls
- **Penetration Testing**: Regular security assessments

### Incident Response

1. **Detection**: Monitor audit logs for suspicious activity
2. **Containment**: Disable affected accounts/sessions
3. **Investigation**: Review audit logs and system state
4. **Recovery**: Restore from backups if needed
5. **Post-Incident**: Update security controls based on lessons learned

### Compliance

- **GDPR**: Full compliance with Articles 15, 17, 30, 32
- **Data Minimization**: Automatic purging of old logs
- **Right to Access**: User data export functionality
- **Right to Erasure**: Secure data anonymization
- **Audit Trail**: Complete logging for Article 30

### Security Best Practices

1. **Never log PII**: All logs are sanitized
2. **Encrypt sensitive data**: All Confidential and Restricted data encrypted
3. **Use parameterized queries**: Prevent SQL injection
4. **Validate all input**: Whitelist validation preferred
5. **Principle of least privilege**: Minimal access rights
6. **Defense in depth**: Multiple security layers
7. **Regular security audits**: Continuous improvement

### Known Limitations

1. **Key Management**: Currently uses environment variables; production should use key management service
2. **MFA**: Multi-factor authentication not implemented
3. **Virus Scanning**: File upload scanning is placeholder
4. **Database Encryption**: SQLite in development; production should use encrypted database
5. **Session Storage**: In-memory in development; production should use Redis

### Security Contact

For security issues, please follow responsible disclosure practices.

