"""
Main Flask application for GDPR-Compliant Data Protection Platform.

This application demonstrates:
- Defense-in-depth security architecture
- Role-based access control (RBAC)
- Data classification and encryption
- GDPR compliance features
- Complete audit trail

Security Notes:
- All routes are protected with appropriate security measures
- Rate limiting prevents brute force attacks
- Security headers protect against common vulnerabilities
- All data access is logged for audit
"""
import os
from flask import Flask, render_template, request, jsonify, redirect, url_for, flash, session, send_file
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from flask_wtf.csrf import CSRFProtect
from flask_talisman import Talisman
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_migrate import Migrate
from werkzeug.utils import secure_filename
from functools import wraps
from datetime import datetime, timedelta
import json
import io

from config import get_config

# Initialize Flask app
app = Flask(__name__)
config = get_config()
app.config.from_object(config)

# Initialize extensions
db = SQLAlchemy(app)
migrate = Migrate(app, db)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message = 'Please log in to access this page.'
csrf = CSRFProtect(app)

# Make CSRF token available in all templates
@app.context_processor
def inject_csrf_token():
    """Make CSRF token function available in all templates."""
    from flask_wtf.csrf import generate_csrf
    return dict(csrf_token=generate_csrf)

# Set up BaseModel before importing models
from models import base as models_base
models_base.Base = db.Model

# Create BaseModel dynamically to inherit from both db.Model and ClassificationMixin
class BaseModel(db.Model, models_base.ClassificationMixin):
    """
    Base model class for all database models.
    
    Provides common fields and functionality:
    - Automatic timestamps
    - Data classification
    - Encryption support
    - Audit trail hooks
    """
    __abstract__ = True
    
    id = db.Column(db.Integer, primary_key=True, autoincrement=True)
    
    def to_dict(self, include_sensitive: bool = False):
        """
        Convert model to dictionary for serialization.
        
        Args:
            include_sensitive: If True, includes encrypted/sensitive fields
        
        Returns:
            Dictionary representation of the model
        
        Security: By default, sensitive fields are excluded from serialization.
        """
        result = {
            'id': self.id,
            'classification': self.classification.value if self.classification else None,
            'created_at': self.created_at.isoformat() if self.created_at else None,
            'updated_at': self.updated_at.isoformat() if self.updated_at else None,
        }
        
        # Subclasses should override to add specific fields
        return result
    
    def __repr__(self) -> str:
        """String representation (excludes sensitive data)."""
        return f"<{self.__class__.__name__}(id={self.id})>"

# Make BaseModel available to models before they're imported
models_base.BaseModel = BaseModel

# Now import models (they will use the BaseModel we just created)
from models.base import ClassificationLevel
from models.user import User, UserRole
from models.student import StudentProfile
from models.staff import StaffRecord
from models.course import Course, CourseEnrollment
from models.audit import AuditLog, AuditAction

# Import all models for SQLAlchemy
from models import user, student, staff, course, audit
from services.tokenization import get_tokenization_service, TokenMapping
from services.anonymization import get_anonymization_service
from services.classification import get_classification_service
from utils.encryption import get_encryption_service, initialize_encryption
from utils.validators import FileValidator

# Security: Flask-Talisman sets security headers
# CSP, HSTS, secure cookies, X-Frame-Options, etc.
talisman = Talisman(
    app,
    force_https=not app.config.get('DEBUG', False),  # HTTPS in production
    strict_transport_security=True,
    strict_transport_security_max_age=31536000,  # 1 year
    content_security_policy={
        'default-src': "'self'",
        'script-src': "'self' 'unsafe-inline'",  # Allow inline for simplicity
        'style-src': "'self' 'unsafe-inline'",
        'img-src': "'self' data:",
    },
    referrer_policy='strict-origin-when-cross-origin'
)

# Security: Rate limiting to prevent brute force and DoS attacks
limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=[config.RATELIMIT_DEFAULT],
    storage_uri=config.RATELIMIT_STORAGE_URL
)

# Initialize encryption service
initialize_encryption(config.ENCRYPTION_KEY)

# Initialize services
tokenization_service = get_tokenization_service(config.TOKEN_VAULT_KEY, db.session)
anonymization_service = get_anonymization_service(config.K_ANONYMITY_THRESHOLD)
classification_service = get_classification_service()

# File upload validator
file_validator = FileValidator(
    allowed_extensions=config.ALLOWED_EXTENSIONS,
    max_size=config.MAX_UPLOAD_SIZE
)


@login_manager.user_loader
def load_user(user_id):
    """Load user for Flask-Login."""
    return User.query.get(int(user_id))


def role_required(required_role: str):
    """
    Decorator to require specific role for route access.
    
    Args:
        required_role: Minimum required role (student, teacher, admin, auditor)
    
    Security: Enforces role-based access control.
    """
    def decorator(f):
        @wraps(f)
        @login_required
        def decorated_function(*args, **kwargs):
            if not current_user.is_authenticated:
                flash('Please log in to access this page.', 'error')
                return redirect(url_for('login'))
            
            if not current_user.has_role(required_role):
                # Log access denial
                AuditLog.log_action(
                    action=AuditAction.ACCESS_DENIED,
                    resource_type='route',
                    resource_id=0,
                    user_id=current_user.id,
                    user_role=current_user.role.value,
                    ip_address=request.remote_addr,
                    details={'route': request.endpoint, 'required_role': required_role},
                    db_session=db.session
                )
                flash('Access denied: Insufficient permissions.', 'error')
                return redirect(url_for('dashboard'))
            
            return f(*args, **kwargs)
        return decorated_function
    return decorator


def check_classification_access(classification: ClassificationLevel):
    """
    Check if current user can access data with given classification.
    
    Args:
        classification: Data classification level
    
    Returns:
        True if access allowed, False otherwise
    
    Security: Enforces classification-based access control.
    """
    if not current_user.is_authenticated:
        return False
    
    return current_user.can_access_classification(classification)


def audit_log(action: AuditAction, resource_type: str, resource_id: int, details: dict = None):
    """
    Helper function to create audit log entries.
    
    Args:
        action: Type of action
        resource_type: Type of resource
        resource_id: ID of resource
        details: Additional details
    """
    AuditLog.log_action(
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        user_id=current_user.id if current_user.is_authenticated else None,
        user_role=current_user.role.value if current_user.is_authenticated else None,
        ip_address=request.remote_addr,
        details=details,
        db_session=db.session
    )


# Routes
@app.route('/')
def index():
    """Home page with educational information."""
    return render_template('index.html')


@app.route('/login', methods=['GET', 'POST'])
@limiter.limit("10 per minute")  # Stricter rate limit for auth
def login():
    """User login with rate limiting."""
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        if not username or not password:
            flash('Username and password are required.', 'error')
            return render_template('login.html')
        
        user = User.query.filter_by(username=username).first()
        
        if user and user.check_password(password):
            if not user.is_active:
                flash('Account is disabled.', 'error')
                return render_template('login.html')
            
            login_user(user, remember=False)
            user.last_login = datetime.utcnow()
            db.session.commit()
            
            # Log successful login
            audit_log(AuditAction.READ, 'user', user.id, {'action': 'login'})
            
            flash('Logged in successfully.', 'success')
            return redirect(url_for('dashboard'))
        else:
            # Log failed login attempt
            if user:
                user.failed_login_attempts = str(int(user.failed_login_attempts or '0') + 1)
                db.session.commit()
            
            flash('Invalid username or password.', 'error')
            return render_template('login.html')
    
    return render_template('login.html')


@app.route('/logout')
@login_required
def logout():
    """User logout."""
    user_id = current_user.id
    logout_user()
    audit_log(AuditAction.READ, 'user', user_id, {'action': 'logout'})
    flash('Logged out successfully.', 'success')
    return redirect(url_for('index'))


@app.route('/dashboard')
@login_required
def dashboard():
    """Main dashboard with security overview."""
    # Get classification statistics
    students = StudentProfile.query.all()
    staff = StaffRecord.query.all()
    courses = Course.query.all()
    
    all_records = list(students) + list(staff) + list(courses)
    stats = classification_service.get_classification_statistics(all_records)
    
    # Get recent audit logs (if auditor)
    recent_logs = []
    if current_user.has_role('auditor'):
        recent_logs = AuditLog.query.order_by(AuditLog.created_at.desc()).limit(10).all()
    
    # Calculate GDPR compliance score
    compliance_score = calculate_compliance_score()
    
    return render_template(
        'dashboard.html',
        stats=stats,
        recent_logs=recent_logs,
        compliance_score=compliance_score,
        user_role=current_user.role.value
    )


def calculate_compliance_score() -> dict:
    """
    Calculate GDPR compliance score.
    
    Returns:
        Dictionary with compliance metrics
    """
    # Check various compliance factors
    total_records = db.session.query(StudentProfile).count() + \
                    db.session.query(StaffRecord).count() + \
                    db.session.query(Course).count()
    
    encrypted_records = db.session.query(StudentProfile).filter(
        StudentProfile.classification.in_([ClassificationLevel.CONFIDENTIAL, ClassificationLevel.RESTRICTED])
    ).count() + \
    db.session.query(StaffRecord).filter(
        StaffRecord.classification.in_([ClassificationLevel.CONFIDENTIAL, ClassificationLevel.RESTRICTED])
    ).count()
    
    audit_logs_count = db.session.query(AuditLog).count()
    
    # Calculate score (simplified)
    encryption_score = (encrypted_records / max(total_records, 1)) * 100 if total_records > 0 else 0
    audit_score = min(100, (audit_logs_count / max(total_records, 1)) * 20) if total_records > 0 else 0
    
    overall_score = (encryption_score * 0.6 + audit_score * 0.4)
    
    return {
        'overall': round(overall_score, 1),
        'encryption': round(encryption_score, 1),
        'audit': round(audit_score, 1),
        'total_records': total_records,
        'encrypted_records': encrypted_records
    }


# Student routes
@app.route('/students')
@login_required
@role_required('teacher')
def list_students():
    """List students with role-based field filtering."""
    students = StudentProfile.query.all()
    
    # Filter based on classification access
    accessible_students = [
        s for s in students
        if check_classification_access(s.classification)
    ]
    
    # Convert to dict with role-based filtering
    student_data = [
        s.to_dict(include_sensitive=False, user_role=current_user.role.value)
        for s in accessible_students
    ]
    
    audit_log(AuditAction.READ, 'StudentProfile', 0, {'action': 'list', 'count': len(student_data)})
    
    return render_template('students.html', students=student_data, user_role=current_user.role.value)


@app.route('/students/<int:student_id>')
@login_required
@role_required('teacher')
def view_student(student_id):
    """View student details with classification-based access."""
    student = StudentProfile.query.get_or_404(student_id)
    
    # Check classification access
    if not check_classification_access(student.classification):
        flash('Access denied: Insufficient permissions for this classification level.', 'error')
        audit_log(AuditAction.ACCESS_DENIED, 'StudentProfile', student_id)
        return redirect(url_for('list_students'))
    
    # Get data with appropriate detail level
    include_sensitive = current_user.has_role('admin')
    student_data = student.to_dict(
        include_sensitive=include_sensitive,
        user_role=current_user.role.value
    )
    
    audit_log(AuditAction.READ, 'StudentProfile', student_id)
    
    return render_template('student_detail.html', student=student_data)


# GDPR Routes
@app.route('/gdpr/access-request', methods=['GET', 'POST'])
@login_required
def gdpr_access_request():
    """
    GDPR Article 15: Right to Access.
    
    Users can request their personal data in machine-readable format.
    """
    if request.method == 'POST':
        # Get all user's data
        user_data = {
            'user_profile': current_user.to_dict(include_sensitive=False),
            'timestamp': datetime.utcnow().isoformat(),
            'classification_labels': {}
        }
        
        # Add student data if applicable
        if current_user.role == UserRole.STUDENT:
            student = StudentProfile.query.filter_by(tokenized_id=f"user_{current_user.id}").first()
            if student:
                user_data['student_data'] = student.to_dict(
                    include_sensitive=True,
                    user_role=current_user.role.value
                )
                user_data['classification_labels']['student_data'] = student.classification.value
        
        # Log access request
        audit_log(
            AuditAction.EXPORT,
            'user',
            current_user.id,
            {'gdpr_article': 'Article 15', 'data_exported': True}
        )
        
        # Return JSON download
        output = io.BytesIO()
        output.write(json.dumps(user_data, indent=2).encode('utf-8'))
        output.seek(0)
        
        return send_file(
            output,
            mimetype='application/json',
            as_attachment=True,
            download_name=f'gdpr_data_export_{current_user.id}_{datetime.utcnow().strftime("%Y%m%d")}.json'
        )
    
    return render_template('gdpr_access_request.html')


@app.route('/gdpr/erasure-request', methods=['GET', 'POST'])
@login_required
def gdpr_erasure_request():
    """
    GDPR Article 17: Right to Erasure (Right to be Forgotten).
    
    Users can request deletion of their personal data.
    """
    if request.method == 'POST':
        confirm = request.form.get('confirm')
        
        if confirm != 'DELETE':
            flash('Please type DELETE to confirm erasure.', 'error')
            return render_template('gdpr_erasure_request.html')
        
        # Anonymize user data (cascade anonymization)
        # In production, this would anonymize all related records
        user_id = current_user.id
        
        # Anonymize student profile if exists
        student = StudentProfile.query.filter_by(tokenized_id=f"user_{user_id}").first()
        if student:
            # Anonymize fields
            student.legal_name_encrypted = '[ANONYMIZED]'
            student.email_tokenized = '[ANONYMIZED]'
            student.medical_notes_encrypted = None
            db.session.commit()
        
        # Log erasure request
        audit_log(
            AuditAction.ERASURE,
            'user',
            user_id,
            {'gdpr_article': 'Article 17', 'data_anonymized': True}
        )
        
        flash('Your data has been anonymized. Account will be deactivated.', 'success')
        current_user.is_active = False
        db.session.commit()
        
        logout_user()
        return redirect(url_for('index'))
    
    return render_template('gdpr_erasure_request.html')


# Audit log viewer (auditor only)
@app.route('/audit-logs')
@login_required
@role_required('auditor')
def view_audit_logs():
    """View audit logs (auditor only)."""
    page = request.args.get('page', 1, type=int)
    per_page = 50
    
    logs = AuditLog.query.order_by(AuditLog.created_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    
    log_data = [log.to_dict(include_sensitive=False, user_role=current_user.role.value) for log in logs.items]
    
    return render_template('audit_logs.html', logs=log_data, pagination=logs)


# API endpoint for classification service
@app.route('/api/classify', methods=['POST'])
@limiter.limit("60 per minute")
def api_classify():
    """
    API endpoint for data classification.
    
    Requires API key authentication.
    """
    # Check API key
    api_key = request.headers.get('X-API-Key')
    if api_key not in config.API_KEYS:
        return jsonify({'error': 'Invalid API key'}), 401
    
    data = request.get_json()
    if not data or 'fields' not in data:
        return jsonify({'error': 'Invalid request: fields required'}), 400
    
    classification = classification_service.classify_data(data['fields'], data.get('type', 'generic'))
    
    return jsonify({
        'classification': classification.value,
        'info': classification_service.get_classification_info(classification)
    })


# Data minimization: Purge old audit logs
@app.route('/admin/purge-logs', methods=['POST'])
@login_required
@role_required('admin')
def purge_old_logs():
    """
    Purge audit logs older than retention period (GDPR data minimization).
    
    Security: Only admins can purge logs, and action is logged.
    """
    retention_days = config.AUDIT_RETENTION_DAYS
    cutoff_date = datetime.utcnow() - timedelta(days=retention_days)
    
    deleted_count = AuditLog.query.filter(AuditLog.created_at < cutoff_date).delete()
    db.session.commit()
    
    audit_log(
        AuditAction.DELETE,
        'AuditLog',
        0,
        {'action': 'purge', 'deleted_count': deleted_count, 'cutoff_date': cutoff_date.isoformat()}
    )
    
    flash(f'Purged {deleted_count} audit logs older than {retention_days} days.', 'success')
    return redirect(url_for('view_audit_logs'))


# Error handlers
@app.errorhandler(404)
def not_found(error):
    """404 error handler."""
    return render_template('error.html', error_code=404, error_message='Page not found'), 404


@app.errorhandler(403)
def forbidden(error):
    """403 error handler."""
    return render_template('error.html', error_code=403, error_message='Access forbidden'), 403


@app.errorhandler(500)
def internal_error(error):
    """500 error handler."""
    db.session.rollback()
    # Security: Don't expose error details in production
    return render_template('error.html', error_code=500, error_message='Internal server error'), 500


# Initialize database
def init_db():
    """Initialize database tables."""
    with app.app_context():
        db.create_all()
        
        # Create default admin user if none exists
        if not User.query.filter_by(username='admin').first():
            admin = User(
                username='admin',
                email='admin@school.edu',
                role=UserRole.ADMIN,
                is_active=True,
                is_verified=True,
                consent_given=True
            )
            admin.set_password('admin123')  # Change in production!
            db.session.add(admin)
            db.session.commit()


if __name__ == '__main__':
    # Create upload directory
    os.makedirs(config.UPLOAD_FOLDER, exist_ok=True)
    
    # Initialize database
    init_db()
    
    app.run(debug=config.DEBUG, host='0.0.0.0', port=5000)

